// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
/*
 * Destroying an rpc2 thread with server requests in flight.
 *
 * Every mode holds server requests and destroys the thread.  Unless it says
 * otherwise, the application ends the held requests from inside the destroy,
 * the way a server releases the requests it was holding at shutdown.  Modes:
 *
 *   t60       Six held requests, three on a forechannel connection and three
 *             on a backchannel (a client connection that carries a server
 *             program).  A 50 ms timer ends them, alternately by reply and by
 *             discard, while thread destroy is running.  Thread destroy must
 *             not return before then, the request-end hook must have fired
 *             exactly once for each request, and there is no AddressSanitizer
 *             or LeakSanitizer error.
 *   deadline  Three held requests are never ended.  Thread destroy is given a
 *             100 ms deadline and aborts with a message naming the thread and
 *             listing the held requests.  The test counts the three
 *             "held request xid" lines of the report, and fails if they are
 *             not all there.  No warning is logged first: the deadline is
 *             under five seconds.  A death test.
 *   zero_held Like deadline with a deadline of 0: the timer runs before any
 *             close is processed, so it finds the held requests and aborts.
 *             A death test.
 *   zero_idle Deadline 0 with nothing held and no connection: destroy returns
 *             at once and nothing aborts.
 *   idle_conn A connection with no request in flight is still on the thread
 *             when a deadline of 0 fires, because the timer runs before the
 *             close is processed.  The abort must name the connection, not a
 *             count of requests.  A death test.
 *   connect_in_drain
 *             A timer inside the drain opens a client connection.  Thread
 *             destroy aborts instead of waiting on a connection nothing closes.
 *             A death test.
 *   attached  Thread destroy is called with the server still attached and
 *             aborts.  A death test.
 *   warn      On the virtual clock, two held requests are ended 12 s into the
 *             drain, with a 30 s deadline.  One report naming the two is
 *             logged, at 5 s, and not again.  The report lists the two held
 *             requests, one "held request xid" line each, and the test counts
 *             them.
 *   nolimit   Like warn, but the deadline is UINT64_MAX, which means no
 *             deadline.  The drain must not abort and still reports once, at
 *             5 s, before the release.
 *   nolimit_wrap
 *             The same with the deadline 18446744073710 ms.  Multiplied by
 *             1000 for microseconds and again by 1000 for nanoseconds, that
 *             wraps to 448384 ns, so an unclamped timer is due at once and
 *             aborts the drain with both requests still held.  Unlike
 *             UINT64_MAX, whose wrapped timer sorts last and fires only after
 *             the release, this value makes the mode fail without the clamp.
 *   nolimit_repeat
 *             With no deadline and a request held for 130 s, the report is
 *             logged at 5 s and repeats every minute: three times in all.
 *   quiet     On the virtual clock, two held requests are ended 2 s into the
 *             drain.  The drain finishes before 5 s and logs nothing.  The
 *             loop then runs for 40 s more of virtual time, past the instants
 *             at which the drain's timers would have fired, so a timer left
 *             armed on the stack of thread destroy would be found.
 *   mixed     Five held requests across five connections: three forechannel
 *             connections whose client disconnected first, so their server
 *             side is CLOSING with a request each, then one open forechannel
 *             connection and one open backchannel connection.  The middle
 *             CLOSING connection's request ends by reply before the destroy
 *             (a removal from the middle of the closing list), the server is
 *             detached while the others are held, and a timer ends the rest
 *             during the destroy.  Every request-end hook calls back into the
 *             connection APIs, as an application's hook may.
 *   detach_metric
 *             The served program has a histogram series, so the server binding
 *             creates a histogram instance and every request points at it
 *             (request->metric).  One request is answered, which samples the
 *             instance; a second is held across evpl_rpc2_server_detach, which
 *             frees the instance, and answered afterwards.  The reply must not
 *             touch the freed instance: AddressSanitizer reports
 *             heap-use-after-free if detach left request->metric dangling.  The
 *             series' sample count stays 1, the sample taken before the detach.
 *             Meaningful in the Debug (AddressSanitizer) build; in Release it
 *             passes whatever detach does.
 *   two_servers
 *             Two servers attached to one thread, a connection and a held
 *             request on each.  Detaching the first leaves the second's
 *             connection with its binding: it still counts toward its server,
 *             is still visited by evpl_rpc2_visit_connections, and its request
 *             is still sampled by its metric when it is answered.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include "tests/test_options.h"
#else  /* ifdef _WIN32 */
#include <getopt.h>
#endif /* ifdef _WIN32 */

#include "prometheus-c.h"

#include "server_shutdown_drain_xdr.h"
#include "lifecycle_harness.h"
#ifndef _WIN32
#include "lifecycle_death.h"
#endif /* ifndef _WIN32 */

enum mode {
    MODE_T60,
    MODE_DEADLINE,
    MODE_WARN,
    MODE_QUIET,
    MODE_DETACH_METRIC,
    MODE_MIXED,
    MODE_NOLIMIT,
    MODE_NOLIMIT_WRAP,
    MODE_NOLIMIT_REPEAT,
    MODE_ZERO_HELD,
    MODE_ZERO_IDLE,
    MODE_IDLE_CONN,
    MODE_CONNECT_IN_DRAIN,
    MODE_ATTACHED,
    MODE_TWO_SERVERS,
};

#define VIRTUAL_STEP_NS (100ULL * 1000 * 1000)

static enum evpl_protocol_id  proto = EVPL_STREAM_SOCKET_TCP;
static int                    port  = 8000;
static enum mode              mode  = MODE_T60;
static const char            *argv0;
static const char            *proto_name;

static struct lc_fixture      fixture;
static struct lc_state        state;
static struct lc_call         calls[LC_MAX_HELD];
static struct evpl_timer      release_timer;
static int                    draining; /* the virtual clock advances */
static int                    warnings; /* drain warnings logged */
static int                    held_lines; /* "held request xid" lines logged */

static struct evpl_loop_hooks hooks;

/* Real wall time allowed between the last release and the return of thread
 * destroy.  A drain that wakes on the last request ends in well under a
 * second; one that sleeps to its 5000 ms deadline takes over five. */
#define DESTROY_AFTER_RELEASE_MAX_NS (2000ULL * 1000 * 1000)

static uint64_t
real_now_ns(void)
{
    struct timespec ts;

    evpl_clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ULL + (uint64_t) ts.tv_nsec;
} /* real_now_ns */

static uint64_t released_ns; /* real clock at the release */

static int
death_mode(void)
{
    return mode == MODE_DEADLINE || mode == MODE_ZERO_HELD ||
           mode == MODE_IDLE_CONN || mode == MODE_CONNECT_IN_DRAIN ||
           mode == MODE_ATTACHED;
} /* death_mode */

static int
nolimit_mode(void)
{
    return mode == MODE_NOLIMIT || mode == MODE_NOLIMIT_WRAP ||
           mode == MODE_NOLIMIT_REPEAT;
} /* nolimit_mode */

/* Looking a protocol up initializes evpl, and the virtual clock has to be set
 * before that, so the name is kept until the mode's runner has initialized
 * evpl. */
static void
resolve_protocol(void)
{
    if (proto_name &&
        evpl_protocol_lookup(&proto, proto_name)) {
        fprintf(stderr, "Invalid protocol '%s'\n", proto_name);
        exit(1);
    }
} /* resolve_protocol */

/* Counts the drain warning and still prints every line. */
static void
log_probe(
    const char *level,
    const char *module,
    const char *srcfile,
    int         lineno,
    const char *fmt,
    va_list     argp)
{
    char text[512];

    (void) srcfile;
    (void) lineno;

    vsnprintf(text, sizeof(text), fmt, argp);
    fprintf(stderr, "%s %s: %s\n", level, module, text);

    if (strstr(text, "drain: still draining: 2 server requests in flight")) {
        warnings++;
    }

    if (strstr(text, "drain: held request xid ")) {
        held_lines++;
    }

    /* The deadline report lists its three held requests before it aborts.
     * The abort follows this message, so the check has to be made here; the
     * FAIL line fails the test even though the child still dies of SIGABRT. */
    if (mode == MODE_DEADLINE &&
        strstr(text, "drain: connections or requests still held") &&
        held_lines != 3) {
        fprintf(stderr, "FAIL: the deadline report listed %d held requests, "
                "expected 3\n", held_lines);
    }
} /* log_probe */

/* On the virtual clock time moves only when the test moves it: 100 ms for
 * every pass of the event loop inside thread destroy. */
static void
advance_clock(
    struct evpl *evpl,
    void        *private_data)
{
    (void) evpl;
    (void) private_data;

    if (draining) {
        evpl_virtual_clock_advance(VIRTUAL_STEP_NS);
    }
} /* advance_clock */

/* The application ends every request it holds, from inside the drain. */
static void
release_all(
    struct evpl       *evpl,
    struct evpl_timer *timer)
{
    int i;

    (void) timer;

    if (mode == MODE_WARN || mode == MODE_NOLIMIT ||
        mode == MODE_NOLIMIT_WRAP) {
        evpl_test_abort_if(warnings != 1,
                           "at the release the drain had logged %d warnings, "
                           "expected 1", warnings);
        evpl_test_abort_if(held_lines != 2,
                           "at the release the drain had listed %d held "
                           "requests, expected the 2 of one report",
                           held_lines);
    }

    if (mode == MODE_NOLIMIT_REPEAT) {
        evpl_test_abort_if(warnings != 3,
                           "at the release the drain had logged %d reports, "
                           "expected 3 (5 s, 65 s, 125 s)", warnings);
        evpl_test_abort_if(held_lines != 6,
                           "at the release the drain had listed %d held "
                           "requests, expected 6 (2 in each of 3 reports)",
                           held_lines);
    }

    if (mode == MODE_QUIET) {
        evpl_test_abort_if(warnings != 0,
                           "the drain logged %d warnings before it finished",
                           warnings);
    }

    for (i = 0; i < state.nheld; i++) {
        if (state.held[i].encoding) {
            lc_release(evpl, &state, i, i & 1);
        }
    }

    released_ns = real_now_ns();
} /* release_all */

/* Hold `nfore` requests on a forechannel connection and `nback` on a
 * backchannel one. */
static void
hold_requests(
    int nfore,
    int nback)
{
    int i;

    if (nfore) {
        struct evpl_rpc2_conn *a = lc_connect(&fixture, &state, proto, 0);

        for (i = 0; i < nfore; i++) {
            lc_send_greet(fixture.evpl, &fixture.fore, a, 10 + i, &calls[i]);
        }
    }

    if (nback) {
        lc_connect(&fixture, &state, proto, 1);

        for (i = 0; i < nback; i++) {
            lc_send_greet(fixture.evpl, &fixture.fore,
                          state.accepted[state.naccepted - 1], 50 + i,
                          &calls[nfore + i]);
        }
    }

    lc_wait_until(&fixture, &state.nheld, nfore + nback, 5000,
                  "requests to be held");
} /* hold_requests */

/* The sample count of the one series the detach_metric mode registers, read
 * from the metrics' text exposition: the line is
 * rpc2_detach_test_seconds_count{test="detach"} <n>.  Returns -1 if absent. */
static long
detach_series_count(struct prometheus_metrics *metrics)
{
    static char scrape[1 << 16];
    const char *key = "rpc2_detach_test_seconds_count{test=\"detach\"} ";
    const char *line;
    int         n;

    n = prometheus_metrics_scrape(metrics, scrape, sizeof(scrape));
    evpl_test_abort_if(n <= 0, "scrape of the detach test's metrics failed");

    line = strstr(scrape, key);

    return line ? strtol(line + strlen(key), NULL, 10) : -1;
} /* detach_series_count */

/* A request held across evpl_rpc2_server_detach, with a metric series. */
static int
run_detach_metric(void)
{
    struct prometheus_metrics          *metrics;
    struct prometheus_histogram        *histogram;
    struct prometheus_histogram_series *series[8] = { NULL };
    struct evpl_rpc2_conn              *conn;
    long                                count;

    test_evpl_config();
    resolve_protocol();

    /* A private metrics set: the series belongs to the test, and the binding
     * makes (and, at detach, frees) the instance that requests point at.  The
     * program's procedure GREET is 1; HELLO_V1 has two procedures. */
    metrics   = prometheus_metrics_create(NULL, NULL, 0);
    histogram = prometheus_metrics_create_histogram_time(
        metrics, "rpc2_detach_test_seconds", "detach test request latency", 33);
    series[1] = prometheus_histogram_create_series(
        histogram, (const char *[]) { "test" },
        (const char *[]) { "detach" }, 1);

    lc_setup_metrics(&fixture, &state, proto, port, argv0, series, 8);

    conn = lc_connect(&fixture, &state, proto, 0);
    lc_send_greet(fixture.evpl, &fixture.fore, conn, 1, &calls[0]);
    lc_send_greet(fixture.evpl, &fixture.fore, conn, 2, &calls[1]);
    lc_wait_until(&fixture, &state.nheld, 2, 5000, "requests to be held");

    /* The first request is answered while the instance is alive: the sample
     * proves that the metric is wired to the requests at all. */
    lc_release(fixture.evpl, &state, 0, 0);
    lc_wait_until(&fixture, &calls[0].done, 1, 5000, "the first reply");
    count = detach_series_count(metrics);
    evpl_test_abort_if(count != 1,
                       "after the first reply the series counted %ld samples, "
                       "expected 1", count);

    /* The detach frees the binding's instance while request 2 is held. */
    evpl_rpc2_server_stop(fixture.server);
    evpl_rpc2_server_detach(fixture.thread, fixture.server);

    /* The late reply samples request->metric, unless detach cleared it. */
    lc_release(fixture.evpl, &state, 1, 0);
    lc_wait_until(&fixture, &calls[1].done, 1, 5000, "the reply held across "
                  "detach");
    evpl_test_abort_if(calls[1].status != 0 || calls[1].reply_id != 2,
                       "the reply held across detach arrived with status %d "
                       "id %u, expected 0 and 2", calls[1].status,
                       calls[1].reply_id);

    count = detach_series_count(metrics);
    evpl_test_abort_if(count != 1,
                       "after the reply held across detach the series counted "
                       "%ld samples, expected 1 (the cleared request is not "
                       "sampled)", count);

    evpl_test_abort_if(state.held[0].ends != 1 || state.held[1].ends != 1,
                       "request ends %d %d, expected 1 1", state.held[0].ends,
                       state.held[1].ends);

    evpl_rpc2_thread_destroy(fixture.thread, 5000);
    evpl_rpc2_server_destroy(fixture.server);
    evpl_destroy(fixture.evpl);

    prometheus_histogram_destroy_series(histogram, series[1]);
    prometheus_histogram_destroy(metrics, histogram);
    prometheus_metrics_destroy(metrics);

    printf("Test PASSED\n");
    return 0;
} /* run_detach_metric */

/* A request-end hook that calls back into the connection APIs, as an
 * application's hook may: the connection must still be valid and owned by the
 * thread while the hook runs, at DISCONNECTED time and during thread destroy
 * alike. */
struct reentrant {
    struct lc_held        *held;
    struct evpl_rpc2_conn *conn;
};

static struct reentrant reentrant[LC_MAX_HELD];
static int              reentries;

static void
reentrant_end(void *private_data)
{
    struct reentrant *r = private_data;
    uint64_t          tag;

    tag = evpl_rpc2_conn_get_application_tag(r->conn);
    evpl_rpc2_conn_set_application_tag(r->conn, tag + 1);
    (void) evpl_rpc2_conn_get_private_data(r->conn);
    reentries++;

    lc_request_end(r->held);
} /* reentrant_end */

/* Route the end hook of held request `slot` through reentrant_end. */
static void
make_reentrant(
    int                    slot,
    struct evpl_rpc2_conn *conn)
{
    reentrant[slot].held = &state.held[slot];
    reentrant[slot].conn = conn;

    state.held[slot].encoding->request_end_cb      = reentrant_end;
    state.held[slot].encoding->request_end_private = &reentrant[slot];
} /* make_reentrant */

static int
run_mixed(void)
{
    struct evpl_rpc2_conn *client[3], *server[3], *open_fore, *open_back;
    struct evpl_rpc2_conn *open_back_server, *open_fore_server;
    int                    i;

    test_evpl_config();
    resolve_protocol();
    lc_setup(&fixture, &state, proto, port, argv0);

    /* Three connections whose client leaves with a request held: the server
     * side becomes CLOSING.  They disconnect one at a time, so the closing
     * list holds them in slot order. */
    for (i = 0; i < 3; i++) {
        client[i] = lc_connect_pair(&fixture, &state, proto, 0, &server[i]);
        lc_send_greet(fixture.evpl, &fixture.fore, client[i], 10 + i,
                      &calls[i]);
        lc_wait_until(&fixture, &state.nheld, i + 1, 5000,
                      "a request to be held");
        make_reentrant(i, server[i]);

        evpl_rpc2_client_disconnect(fixture.thread, client[i]);
        lc_wait_until(&fixture, &state.server_disconnects, i + 1, 5000,
                      "the server side to disconnect");
    }

    /* One forechannel and one backchannel connection stay open. */
    open_fore = lc_connect_pair(&fixture, &state, proto, 0, &open_fore_server);
    lc_send_greet(fixture.evpl, &fixture.fore, open_fore, 20, &calls[3]);
    lc_wait_until(&fixture, &state.nheld, 4, 5000, "a request to be held");
    make_reentrant(3, open_fore_server);

    open_back = lc_connect_pair(&fixture, &state, proto, 1, &open_back_server);
    lc_send_greet(fixture.evpl, &fixture.fore, open_back_server, 30,
                  &calls[4]);
    lc_wait_until(&fixture, &state.nheld, 5, 5000, "a request to be held");
    evpl_test_abort_if(!state.held[4].back,
                       "the fifth request did not arrive on a client "
                       "connection");
    make_reentrant(4, open_back);

    /* The middle CLOSING connection's request ends while the other two stay
     * on the closing list. */
    lc_release(fixture.evpl, &state, 1, 0);
    evpl_test_abort_if(state.held[1].ends != 1 || state.total_ends != 1,
                       "after releasing the middle request: ends %d, total "
                       "%d, expected 1 and 1", state.held[1].ends,
                       state.total_ends);

    /* The detach leaves the CLOSING connections and the open ones holding
     * requests; the rest end during the destroy. */
    evpl_rpc2_server_stop(fixture.server);
    evpl_rpc2_server_detach(fixture.thread, fixture.server);

    evpl_add_oneshot_timer(fixture.evpl, &release_timer, release_all,
                           50 * 1000);

    draining = 1;
    evpl_rpc2_thread_destroy(fixture.thread, 5000);
    draining = 0;

    evpl_test_abort_if(real_now_ns() - released_ns >= DESTROY_AFTER_RELEASE_MAX_NS,
                       "thread destroy took %llu ms after the last release, "
                       "expected under %llu ms: the drain did not wake when "
                       "its last request ended",
                       (unsigned long long) ((real_now_ns() - released_ns) /
                                             1000000),
                       (unsigned long long) (DESTROY_AFTER_RELEASE_MAX_NS /
                                             1000000));

    evpl_test_abort_if(state.released != 5,
                       "thread destroy returned with %d of 5 held requests "
                       "still unreleased", 5 - state.released);
    for (i = 0; i < 5; i++) {
        evpl_test_abort_if(state.held[i].ends != 1,
                           "held request %d ended %d times, expected once", i,
                           state.held[i].ends);
    }
    evpl_test_abort_if(reentries != 5,
                       "the request-end hook ran its connection calls %d "
                       "times, expected 5", reentries);

    evpl_rpc2_server_destroy(fixture.server);
    evpl_destroy(fixture.evpl);

    printf("Test PASSED\n");
    return 0;
} /* run_mixed */

/* Counts the connections evpl_rpc2_visit_connections reports for `server`. */
struct visit_count {
    struct evpl_rpc2_server *server;
    int                      n;
};

static int
count_visit(
    const struct evpl_rpc2_connection_info *info,
    void                                   *private_data)
{
    struct visit_count *vc = private_data;

    if (info->server == vc->server) {
        vc->n++;
    }

    return 1;
} /* count_visit */

static int
visits_of(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_server *server)
{
    struct visit_count vc = { server, 0 };
    int                truncated;

    evpl_rpc2_visit_connections(thread, 64, count_visit, &vc, &truncated);

    return vc.n;
} /* visits_of */

/* Two servers on one thread; detaching one must leave the other's connections
 * as they were. */
static int
run_two_servers(void)
{
    struct prometheus_metrics          *metrics;
    struct prometheus_histogram        *histogram;
    struct prometheus_histogram_series *series[8] = { NULL };
    struct evpl_rpc2_server            *second;
    struct evpl_endpoint               *second_endpoint;
    struct evpl_rpc2_conn              *conn1, *conn2, *server_side2;
    long                                count;
    int                                 want;

    test_evpl_config();
    resolve_protocol();

    metrics   = prometheus_metrics_create(NULL, NULL, 0);
    histogram = prometheus_metrics_create_histogram_time(
        metrics, "rpc2_detach_test_seconds", "detach test request latency", 33);
    series[1] = prometheus_histogram_create_series(
        histogram, (const char *[]) { "test" },
        (const char *[]) { "detach" }, 1);

    lc_setup_metrics(&fixture, &state, proto, port, argv0, series, 8);

    /* The second server serves the same program on an address of its own. */
    second          = evpl_rpc2_server_init(fixture.programs, 1);
    second_endpoint = evpl_endpoint_create(
        test_address(proto, evpl_protocol_is_inproc(proto) ?
                     "inproc://rpc2-drain-second" : "127.0.0.1", argv0),
        evpl_protocol_is_inproc(proto) ? 0 : port + 1);
    evpl_test_abort_if(evpl_rpc2_server_start(second, proto, second_endpoint),
                       "the second server could not listen");
    evpl_rpc2_server_attach(fixture.thread, second, &state);

    /* A connection and a held request on each server. */
    conn1 = lc_connect(&fixture, &state, proto, 0);
    lc_send_greet(fixture.evpl, &fixture.fore, conn1, 1, &calls[0]);
    lc_wait_until(&fixture, &state.nheld, 1, 5000, "the first request");

    want  = state.naccepted + 1;
    conn2 = evpl_rpc2_client_connect(fixture.thread, proto, second_endpoint,
                                     NULL, 0, NULL);
    evpl_test_abort_if(!conn2, "no client for the second server");
    lc_wait_until(&fixture, &state.naccepted, want, 5000,
                  "the second server to accept");
    server_side2 = state.accepted[want - 1];
    lc_send_greet(fixture.evpl, &fixture.fore, conn2, 2, &calls[1]);
    lc_wait_until(&fixture, &state.nheld, 2, 5000, "the second request");

    evpl_test_abort_if(evpl_rpc2_server_connection_count(fixture.thread,
                                                         fixture.server) != 1 ||
                       evpl_rpc2_server_connection_count(fixture.thread,
                                                         second) != 1,
                       "each server should hold one connection");

    evpl_rpc2_server_stop(fixture.server);
    evpl_rpc2_server_detach(fixture.thread, fixture.server);

    evpl_test_abort_if(server_side2->server_binding == NULL,
                       "detaching the first server stripped the second "
                       "server's connection of its binding");
    evpl_test_abort_if(evpl_rpc2_server_connection_count(fixture.thread,
                                                         second) != 1,
                       "the second server lost its connection count (%u)",
                       evpl_rpc2_server_connection_count(fixture.thread,
                                                         second));
    evpl_test_abort_if(visits_of(fixture.thread, second) != 1,
                       "evpl_rpc2_visit_connections no longer reports the "
                       "second server's connection");
    evpl_test_abort_if(visits_of(fixture.thread, fixture.server) != 0,
                       "evpl_rpc2_visit_connections still reports a "
                       "connection of the detached server");

    /* The second server's request is still sampled by its metric; the first
     * server's, which forgot its metric, is not and does not fault. */
    lc_release(fixture.evpl, &state, 1, 0);
    lc_wait_until(&fixture, &calls[1].done, 1, 5000, "the second reply");
    count = detach_series_count(metrics);
    evpl_test_abort_if(count != 1,
                       "after the second server's reply the series counted "
                       "%ld samples, expected 1", count);

    lc_release(fixture.evpl, &state, 0, 0);
    lc_wait_until(&fixture, &calls[0].done, 1, 5000, "the first reply");
    count = detach_series_count(metrics);
    evpl_test_abort_if(count != 1,
                       "after the detached server's reply the series counted "
                       "%ld samples, expected 1", count);

    evpl_rpc2_server_stop(second);
    evpl_rpc2_server_detach(fixture.thread, second);
    evpl_rpc2_thread_destroy(fixture.thread, 5000);
    evpl_rpc2_server_destroy(second);
    evpl_rpc2_server_destroy(fixture.server);
    evpl_destroy(fixture.evpl);

    prometheus_histogram_destroy_series(histogram, series[1]);
    prometheus_histogram_destroy(metrics, histogram);
    prometheus_metrics_destroy(metrics);

    printf("Test PASSED\n");
    return 0;
} /* run_two_servers */

/* A client connection opened from inside the drain. */
static void
connect_in_drain(
    struct evpl       *evpl,
    struct evpl_timer *timer)
{
    (void) evpl;
    (void) timer;

    evpl_rpc2_client_connect(fixture.thread, proto, fixture.endpoint, NULL, 0,
                             NULL);
} /* connect_in_drain */

static int
run(void)
{
    struct evpl_global_config *config        = evpl_global_config_init();
    int                        virtual_clock = mode == MODE_WARN ||
        mode == MODE_QUIET || nolimit_mode();
    int                        detach = 1;
    uint64_t                   deadline_ms = 5000, release_ms = 0;
    int                        nheld = 0, i;

    evpl_global_config_set_tls_verify_peer(config, 0);
    test_evpl_set_core_mech(config);
    if (virtual_clock) {
        evpl_global_config_set_virtual_clock(config, 1);
    }
    evpl_init(config);
    resolve_protocol();

    lc_setup(&fixture, &state, proto, port, argv0);

    switch (mode) {
        case MODE_T60:
            hold_requests(3, 3);
            nheld      = 6;
            release_ms = 50;
            break;
        case MODE_DEADLINE:
            evpl_set_log_fn(log_probe, NULL);
            hold_requests(3, 0);
            nheld       = 3;
            deadline_ms = 100;
            break;
        case MODE_WARN:
            evpl_set_log_fn(log_probe, NULL);
            hold_requests(1, 1);
            nheld       = 2;
            deadline_ms = 30000;
            release_ms  = 12000;
            break;
        case MODE_NOLIMIT:
        case MODE_NOLIMIT_WRAP:
            evpl_set_log_fn(log_probe, NULL);
            hold_requests(1, 1);
            nheld       = 2;
            deadline_ms = mode == MODE_NOLIMIT ? UINT64_MAX : 18446744073710ULL;
            release_ms  = 12000;
            break;
        case MODE_NOLIMIT_REPEAT:
            evpl_set_log_fn(log_probe, NULL);
            hold_requests(1, 1);
            nheld       = 2;
            deadline_ms = UINT64_MAX;
            release_ms  = 130000;
            break;
        case MODE_QUIET:
            evpl_set_log_fn(log_probe, NULL);
            hold_requests(1, 1);
            nheld       = 2;
            deadline_ms = 30000;
            release_ms  = 2000;
            break;
        case MODE_ZERO_HELD:
            hold_requests(3, 0);
            nheld       = 3;
            deadline_ms = 0;
            break;
        case MODE_ZERO_IDLE:
            deadline_ms = 0;
            break;
        case MODE_IDLE_CONN:
            lc_connect(&fixture, &state, proto, 0);
            deadline_ms = 0;
            break;
        case MODE_CONNECT_IN_DRAIN:
            hold_requests(1, 0);
            nheld = 1;
            evpl_add_oneshot_timer(fixture.evpl, &release_timer,
                                   connect_in_drain, 50 * 1000);
            break;
        case MODE_ATTACHED:
            detach = 0;
            break;
        case MODE_DETACH_METRIC:
        case MODE_TWO_SERVERS:
        case MODE_MIXED:
            evpl_test_abort_if(1, "this mode has its own runner");
            break;
    } /* switch */

    if (detach) {
        evpl_rpc2_server_stop(fixture.server);
        evpl_rpc2_server_detach(fixture.thread, fixture.server);
    }

    if (release_ms) {
        evpl_add_oneshot_timer(fixture.evpl, &release_timer, release_all,
                               release_ms * 1000);
    }

    if (virtual_clock) {
        hooks.iteration_end = advance_clock;
        evpl_set_loop_hooks(fixture.evpl, &hooks);
    }

    draining = 1;
    evpl_rpc2_thread_destroy(fixture.thread, deadline_ms);
    draining = 0;

    if (mode == MODE_T60) {
        evpl_test_abort_if(real_now_ns() - released_ns >= DESTROY_AFTER_RELEASE_MAX_NS,
                           "thread destroy took %llu ms after the last release, "
                           "expected under %llu ms: the drain did not wake when "
                           "its last request ended",
                           (unsigned long long) ((real_now_ns() - released_ns) /
                                                 1000000),
                           (unsigned long long) (DESTROY_AFTER_RELEASE_MAX_NS /
                                                 1000000));
    }

    if (death_mode()) {
        fprintf(stderr, "no abort\n");
        return 0;
    }

    evpl_test_abort_if(state.released != nheld,
                       "thread destroy returned with %d of %d held requests "
                       "still unreleased", nheld - state.released, nheld);

    for (i = 0; i < nheld; i++) {
        evpl_test_abort_if(state.held[i].ends != 1,
                           "held request %d ended %d times, expected once", i,
                           state.held[i].ends);
    }

    if (mode == MODE_WARN || mode == MODE_NOLIMIT ||
        mode == MODE_NOLIMIT_WRAP) {
        evpl_test_abort_if(warnings != 1,
                           "the drain logged %d warnings in all, expected 1",
                           warnings);
        evpl_test_abort_if(held_lines != 2,
                           "the drain listed %d held requests in all, "
                           "expected 2",
                           held_lines);
    }

    if (mode == MODE_NOLIMIT_REPEAT) {
        evpl_test_abort_if(warnings != 3,
                           "the drain logged %d reports in all, expected 3",
                           warnings);
        evpl_test_abort_if(held_lines != 6,
                           "the drain listed %d held requests in all, "
                           "expected 6",
                           held_lines);
    }

    if (mode == MODE_QUIET) {
        evpl_test_abort_if(warnings != 0,
                           "the drain logged %d warnings, expected none",
                           warnings);
    }

    if (mode == MODE_QUIET) {
        /* The thread is gone.  Run the loop past the instants at which the
         * drain's warning and deadline would have fired: a timer left armed on
         * the stack of thread destroy is found here. */
        draining = 1;
        lc_settle(&fixture, 400);
        draining = 0;
    }

    evpl_set_loop_hooks(fixture.evpl, NULL);
    evpl_rpc2_server_destroy(fixture.server);
    evpl_destroy(fixture.evpl);

    printf("Test PASSED\n");
    return 0;
} /* run */

static void
usage(const char *prog_name)
{
    fprintf(stderr,
            "Usage: %s [-r protocol] [-p port] -m t60|deadline|zero_held|zero_idle|idle_conn|connect_in_drain|attached|warn|nolimit|nolimit_wrap|nolimit_repeat|quiet|detach_metric|mixed|two_servers\n",
            prog_name);
    exit(1);
} /* usage */

int
main(
    int   argc,
    char *argv[])
{
    int opt;

    argv0 = argv[0];

    while ((opt = getopt(argc, argv, "r:p:m:")) != -1) {
        switch (opt) {
            case 'r':
                proto_name = optarg;
                break;
            case 'p':
                port = atoi(optarg);
                break;
            case 'm':
                if (!strcmp(optarg, "t60")) {
                    mode = MODE_T60;
                } else if (!strcmp(optarg, "deadline")) {
                    mode = MODE_DEADLINE;
                } else if (!strcmp(optarg, "warn")) {
                    mode = MODE_WARN;
                } else if (!strcmp(optarg, "nolimit")) {
                    mode = MODE_NOLIMIT;
                } else if (!strcmp(optarg, "nolimit_wrap")) {
                    mode = MODE_NOLIMIT_WRAP;
                } else if (!strcmp(optarg, "nolimit_repeat")) {
                    mode = MODE_NOLIMIT_REPEAT;
                } else if (!strcmp(optarg, "zero_held")) {
                    mode = MODE_ZERO_HELD;
                } else if (!strcmp(optarg, "zero_idle")) {
                    mode = MODE_ZERO_IDLE;
                } else if (!strcmp(optarg, "idle_conn")) {
                    mode = MODE_IDLE_CONN;
                } else if (!strcmp(optarg, "connect_in_drain")) {
                    mode = MODE_CONNECT_IN_DRAIN;
                } else if (!strcmp(optarg, "attached")) {
                    mode = MODE_ATTACHED;
                } else if (!strcmp(optarg, "two_servers")) {
                    mode = MODE_TWO_SERVERS;
                } else if (!strcmp(optarg, "quiet")) {
                    mode = MODE_QUIET;
                } else if (!strcmp(optarg, "detach_metric")) {
                    mode = MODE_DETACH_METRIC;
                } else if (!strcmp(optarg, "mixed")) {
                    mode = MODE_MIXED;
                } else {
                    usage(argv[0]);
                }
                break;
            default:
                usage(argv[0]);
        } /* switch */
    }

    if (death_mode()) {
#ifdef _WIN32
        fprintf(stderr, "a death test needs fork\n");
        return 1;
#else  /* ifdef _WIN32 */
        return lc_expect_abort(run);
#endif /* ifdef _WIN32 */
    }

    if (mode == MODE_TWO_SERVERS) {
        return run_two_servers();
    }

    if (mode == MODE_DETACH_METRIC) {
        return run_detach_metric();
    }

    if (mode == MODE_MIXED) {
        return run_mixed();
    }

    return run();
} /* main */
