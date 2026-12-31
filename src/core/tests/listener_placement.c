// SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
//
// SPDX-License-Identifier: LGPL-2.1-only

/*
 * Listener connection placement.  The policy cases drive the placement layer
 * with made-up addresses; the lifetime cases use real listeners, workers and
 * connections.  Run with the argument "io_uring" to repeat the client identity
 * case over io_uring TCP, whose accept does not return the peer address.
 */

#include "core/os.h"
#include <errno.h>
#include <stdatomic.h>

#include "core/evpl.h"
#include "core/address.h"
#include "core/placement.h"
#include "tests/test_common.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #c); abort(); } } while (0)

#define MAX_WORKERS 64
#define MAX_CONNS   1024
#define WAIT_MS     10000

/* ------------------------------------------------------------------------- */
/* Direct use of the placement layer                                          */
/* ------------------------------------------------------------------------- */

/* A listener's view: attached workers in attach order, and the rotor. */
struct model {
    struct evpl_placement *placement;
    int                    num;
    int                    rotor;
    int                    worker[MAX_WORKERS]; /* test id, attach order */
    int                    slot[MAX_WORKERS];
    int                    live[MAX_WORKERS];   /* indexed by test id */
};

struct mconn {
    struct evpl_placement_token *token;
    int                          worker;
};

/* The library's allocator is not exported; placement only reads the address. */
static struct evpl_address *
addr_new(
    const void *sa,
    socklen_t   len)
{
    struct evpl_address *address = calloc(1, sizeof(*address));

    CHECK(address);
    address->addr    = (struct sockaddr *) &address->sa;
    address->addrlen = len;
    if (len) {
        memcpy(address->addr, sa, len);
    }

    return address;
} /* addr_new */

static struct evpl_address *
addr4(
    const char *ip,
    int         port)
{
    struct sockaddr_in sin;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port   = htons(port);
    CHECK(inet_pton(AF_INET, ip, &sin.sin_addr) == 1);

    return addr_new(&sin, sizeof(sin));
} /* addr4 */

static struct evpl_address *
addr6(
    const char *ip,
    int         port,
    int         scope)
{
    struct sockaddr_in6 sin6;

    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family   = AF_INET6;
    sin6.sin6_port     = htons(port);
    sin6.sin6_scope_id = scope;
    CHECK(inet_pton(AF_INET6, ip, &sin6.sin6_addr) == 1);

    return addr_new(&sin6, sizeof(sin6));
} /* addr6 */

static void
addr_free(struct evpl_address *address)
{
    free(address);
} /* addr_free */

static void
model_attach(
    struct model *m,
    int           id)
{
    m->worker[m->num] = id;
    m->slot[m->num]   = evpl_placement_attach(m->placement);
    m->num++;
} /* model_attach */

static void
model_detach(
    struct model *m,
    int           id)
{
    for (int i = 0; i < m->num; i++) {
        if (m->worker[i] != id) {
            continue;
        }
        evpl_placement_detach(m->placement, m->slot[i]);
        memmove(&m->worker[i], &m->worker[i + 1], (m->num - i - 1) * sizeof(int));
        memmove(&m->slot[i], &m->slot[i + 1], (m->num - i - 1) * sizeof(int));
        m->num--;
        if (m->rotor >= m->num) {
            m->rotor = 0;
        }
        return;
    }
    CHECK(0);
} /* model_detach */

static void
model_init(
    struct model *m,
    int           workers)
{
    memset(m, 0, sizeof(*m));
    m->placement = evpl_placement_create("client_balanced");
    CHECK(m->placement);

    for (int i = 0; i < workers; i++) {
        model_attach(m, i);
    }
} /* model_init */

static struct mconn
model_open(
    struct model              *m,
    const struct evpl_address *address)
{
    struct mconn c;
    int          index;

    c.token = evpl_placement_acquire(m->placement, address, m->rotor, &index);
    CHECK(index >= 0 && index < m->num);
    m->rotor = (index + 1) % m->num;
    c.worker = m->worker[index];
    m->live[c.worker]++;

    return c;
} /* model_open */

static void
model_close(
    struct model *m,
    struct mconn  c)
{
    evpl_placement_token_release(c.token);
    m->live[c.worker]--;
} /* model_close */

static void
check_stats(
    struct evpl_placement *placement,
    uint32_t               connections,
    uint32_t               clients)
{
    uint32_t got_connections, got_clients;
    int      slots;

    evpl_placement_stats(placement, &got_connections, &got_clients, &slots);
    CHECK(got_connections == connections);
    CHECK(got_clients == clients);
} /* check_stats */

/* The counts of n workers differ by at most one. */
static void
check_even(
    const int *count,
    int        n)
{
    int min = count[0], max = count[0];

    for (int i = 1; i < n; i++) {
        min = count[i] < min ? count[i] : min;
        max = count[i] > max ? count[i] : max;
    }
    CHECK(max - min <= 1);
} /* check_even */

static void
test_spread(void)
{
    struct evpl_address *a = addr4("10.0.0.1", 700);

    /* Fewer than, exactly and more than the number of workers. */
    for (int n = 1; n <= 11; n++) {
        struct model m;
        struct mconn c[16];

        model_init(&m, 4);
        for (int i = 0; i < n; i++) {
            c[i] = model_open(&m, a);
        }
        check_even(m.live, 4);
        check_stats(m.placement, n, 1);
        for (int i = 0; i < n; i++) {
            model_close(&m, c[i]);
        }
        check_stats(m.placement, 0, 0);
        evpl_placement_destroy(m.placement);
    }

    addr_free(a);
} /* test_spread */

static void
test_lockstep(int num_clients)
{
    struct evpl_address *a[4];
    struct model         m;
    struct mconn         c[4][12];
    int                  per_client[4][4] = { { 0 } };

    model_init(&m, 4);

    for (int i = 0; i < num_clients; i++) {
        char ip[32];

        snprintf(ip, sizeof(ip), "10.0.1.%d", i + 1);
        a[i] = addr4(ip, 1000);
    }

    /* Strict rotation would give each of two or four clients only some of the
     * workers. */
    for (int j = 0; j < 12; j++) {
        for (int i = 0; i < num_clients; i++) {
            c[i][j] = model_open(&m, a[i]);
            per_client[i][c[i][j].worker]++;
            check_even(per_client[i], 4);
            check_even(m.live, 4);
        }
    }

    for (int i = 0; i < num_clients; i++) {
        for (int j = 0; j < 12; j++) {
            model_close(&m, c[i][j]);
        }
        addr_free(a[i]);
    }
    check_stats(m.placement, 0, 0);
    evpl_placement_destroy(m.placement);
} /* test_lockstep */

static void
test_reopen(void)
{
    struct evpl_address *a = addr4("10.0.0.1", 700);
    struct evpl_address *b = addr4("10.0.0.2", 700);
    struct model         m;
    struct mconn         c[8], d[8];

    model_init(&m, 4);
    for (int i = 0; i < 8; i++) {
        c[i] = model_open(&m, a);
        d[i] = model_open(&m, b);
    }

    /* A freed place is taken again, wherever the rotor is. */
    for (int i = 0; i < 8; i++) {
        int worker = c[i].worker;

        model_close(&m, c[i]);
        c[i] = model_open(&m, a);
        CHECK(c[i].worker == worker);
    }

    /* A batch closed and reopened. */
    for (int i = 2; i < 7; i++) {
        model_close(&m, c[i]);
    }
    for (int i = 2; i < 7; i++) {
        c[i] = model_open(&m, a);
    }
    for (int i = 0; i < 4; i++) {
        CHECK(m.live[i] == 4);
    }

    /* Everything closed and reopened. */
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < 8; i++) {
            model_close(&m, c[i]);
            model_close(&m, d[i]);
        }
        check_stats(m.placement, 0, 0);
        for (int i = 0; i < 8; i++) {
            c[i] = model_open(&m, a);
            d[i] = model_open(&m, b);
        }
        for (int i = 0; i < 4; i++) {
            CHECK(m.live[i] == 4);
        }
    }

    for (int i = 0; i < 8; i++) {
        model_close(&m, c[i]);
        model_close(&m, d[i]);
    }
    evpl_placement_destroy(m.placement);
    addr_free(a);
    addr_free(b);
} /* test_reopen */

static void
test_many_clients(void)
{
    struct model m;
    struct mconn c[203];

    model_init(&m, 5);
    for (int i = 0; i < 203; i++) {
        struct evpl_address *a;
        char                 ip[32];

        snprintf(ip, sizeof(ip), "10.1.%d.%d", i / 200, i % 200 + 1);
        a    = addr4(ip, 800);
        c[i] = model_open(&m, a);
        addr_free(a);
        check_even(m.live, 5);
    }
    check_stats(m.placement, 203, 203);
    for (int i = 0; i < 203; i++) {
        model_close(&m, c[i]);
    }
    check_stats(m.placement, 0, 0);
    evpl_placement_destroy(m.placement);
} /* test_many_clients */

/* Number of client keys a set of addresses amounts to. */
static void
check_keys(
    struct evpl_address **a,
    int                   n,
    int                   keys)
{
    struct model m;
    struct mconn c[8];

    model_init(&m, 4);
    for (int i = 0; i < n; i++) {
        c[i] = model_open(&m, a[i]);
    }
    check_stats(m.placement, n, keys);
    check_even(m.live, 4);
    for (int i = 0; i < n; i++) {
        model_close(&m, c[i]);
        if (a[i]) {
            addr_free(a[i]);
        }
    }
    check_stats(m.placement, 0, 0);
    evpl_placement_destroy(m.placement);
} /* check_keys */

static void
test_keys(void)
{
    struct evpl_address *ports[]  = { addr4("10.0.0.1", 1), addr4("10.0.0.1", 2), addr4("10.0.0.1", 65000) };
    struct evpl_address *mapped[] = { addr4("10.0.0.1", 1), addr6("::ffff:10.0.0.1", 2, 0) };
    struct evpl_address *v6[]     = { addr6("2001:db8::1", 1, 0), addr6("2001:db8::1", 2, 0),
                                      addr6("2001:db8::2", 1, 0), addr4("10.0.0.1",    1) };
    /* The scope tells link-local peers apart, and nothing else. */
    struct evpl_address *local[]  = { addr6("fe80::1", 1, 1), addr6("fe80::1", 1, 2), addr6("fe80::1", 2, 2) };
    struct evpl_address *global[] = { addr6("2001:db8::1", 1, 1), addr6("2001:db8::1", 1, 2) };
    struct sockaddr_un   sun;
    struct evpl_address *none[4];

    check_keys(ports, 3, 1);
    check_keys(mapped, 2, 1);
    check_keys(v6, 4, 3);
    check_keys(local, 3, 2);
    check_keys(global, 2, 1);

    /* No IP address: placed by the listener total, and counted in it. */
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    none[0]        = NULL;
    none[1]        = addr_new(&sun, sizeof(sun));
    none[2]        = addr_new(NULL, 0);
    none[3]        = NULL;
    check_keys(none, 4, 0);

    {
        struct evpl_address *a = addr4("10.0.0.9", 1);
        struct model         m;
        struct mconn         anon, known[3];

        model_init(&m, 4);
        anon = model_open(&m, NULL);
        for (int i = 0; i < 3; i++) {
            known[i] = model_open(&m, a);
            CHECK(known[i].worker != anon.worker);
        }
        model_close(&m, anon);
        for (int i = 0; i < 3; i++) {
            model_close(&m, known[i]);
        }
        evpl_placement_destroy(m.placement);
        addr_free(a);
    }
} /* test_keys */

/* More workers than the initial capacity, some attached after a client already
 * has counts. */
static void
test_growth(void)
{
    struct evpl_address *a = addr4("10.0.0.1", 700);
    struct model         m;
    struct mconn         c[40];
    int                  n = 0;

    model_init(&m, 3);
    while (n < 3) {
        c[n++] = model_open(&m, a);
    }
    for (int i = 3; i < 40; i++) {
        model_attach(&m, i);
    }
    while (n < 40) {
        c[n++] = model_open(&m, a);
    }
    for (int i = 0; i < 40; i++) {
        CHECK(m.live[i] == 1);
    }
    while (n) {
        model_close(&m, c[--n]);
    }
    check_stats(m.placement, 0, 0);
    evpl_placement_destroy(m.placement);
    addr_free(a);
} /* test_growth */

static void
test_detach(void)
{
    struct evpl_address *a = addr4("10.0.0.1", 700);
    struct model         m;
    struct mconn         c[8], d[8];
    uint32_t             connections, clients;
    int                  slots;

    model_init(&m, 4);
    for (int i = 0; i < 8; i++) {
        c[i] = model_open(&m, a);
    }

    /* Worker 1 leaves with two connections; its slot cannot be reused yet. */
    model_detach(&m, 1);
    model_attach(&m, 4);
    evpl_placement_stats(m.placement, &connections, &clients, &slots);
    CHECK(connections == 8 && slots == 5);

    /* The new worker starts empty and catches up. */
    for (int i = 0; i < 2; i++) {
        d[i] = model_open(&m, a);
        CHECK(d[i].worker == 4);
    }
    for (int i = 0; i < 4; i++) {
        d[2 + i] = model_open(&m, a);
        CHECK(d[2 + i].worker != 1);
    }

    for (int i = 0; i < 8; i++) {
        model_close(&m, c[i]);
    }

    /* Now the slot is free, so the next worker takes it. */
    model_attach(&m, 5);
    evpl_placement_stats(m.placement, &connections, &clients, &slots);
    CHECK(connections == 6 && slots == 5);
    d[6] = model_open(&m, a);
    CHECK(d[6].worker == 5);

    for (int i = 0; i < 7; i++) {
        model_close(&m, d[i]);
    }
    check_stats(m.placement, 0, 0);

    /* Destroyed while a connection is live: the token keeps the state. */
    c[0] = model_open(&m, a);
    evpl_placement_destroy(m.placement);
    model_close(&m, c[0]);

    addr_free(a);
} /* test_detach */

struct hammer {
    struct evpl_placement *placement;
    int                    seed;
};

static void *
hammer_thread(void *arg)
{
    struct hammer               *h = arg;
    struct evpl_placement_token *held[16];
    struct evpl_address         *a[3];
    int                          index;

    for (int i = 0; i < 3; i++) {
        char ip[32];

        snprintf(ip, sizeof(ip), "10.2.0.%d", i + 1);
        a[i] = addr4(ip, h->seed);
    }

    for (int round = 0; round < 500; round++) {
        for (int i = 0; i < 16; i++) {
            held[i] = evpl_placement_acquire(h->placement, a[(i + h->seed) % 3], 0, &index);
        }
        for (int i = 0; i < 16; i++) {
            evpl_placement_token_release(held[i]);
        }
    }

    for (int i = 0; i < 3; i++) {
        addr_free(a[i]);
    }

    return NULL;
} /* hammer_thread */

static void
test_threads(void)
{
    struct evpl_placement *placement = evpl_placement_create("client_balanced");
    struct hammer          h[4];
    pthread_t              thread[4];

    /* One worker stays, so rotor 0 is always valid. */
    evpl_placement_attach(placement);

    for (int i = 0; i < 4; i++) {
        h[i].placement = placement;
        h[i].seed      = i + 1;
        CHECK(pthread_create(&thread[i], NULL, hammer_thread, &h[i]) == 0);
    }

    for (int i = 0; i < 200; i++) {
        int slot = evpl_placement_attach(placement);

        evpl_placement_detach(placement, slot);
    }

    for (int i = 0; i < 4; i++) {
        pthread_join(thread[i], NULL);
    }

    check_stats(placement, 0, 0);
    evpl_placement_destroy(placement);
} /* test_threads */

/* ------------------------------------------------------------------------- */
/* Real listeners, workers and connections, all on this thread                */
/* ------------------------------------------------------------------------- */

struct conn {
    struct evpl_bind *client;
    struct evpl_bind *server;
    int               worker;
    int               connected;
    int               client_gone;
    int               server_gone;
};

struct rig;

struct worker {
    struct rig                   *rig;
    struct evpl                  *evpl;
    struct evpl_listener_binding *binding;
    int                           id;
};

struct rig {
    struct evpl_listener *listener;
    struct evpl          *client;
    struct worker         worker[4];
    int                   num_workers;
    struct conn          *pending;
};

static void
client_notify(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data)
{
    struct conn *conn = private_data;

    (void) evpl;
    (void) bind;

    if (notify->notify_type == EVPL_NOTIFY_CONNECTED) {
        conn->connected = 1;
    } else if (notify->notify_type == EVPL_NOTIFY_DISCONNECTED) {
        conn->client_gone = 1;
    }
} /* client_notify */

static void
server_notify(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data)
{
    struct conn *conn = private_data;

    (void) evpl;
    (void) bind;

    if (notify->notify_type == EVPL_NOTIFY_DISCONNECTED) {
        conn->server_gone = 1;
    }
} /* server_notify */

static void
rig_attach_callback(
    struct evpl             *evpl,
    struct evpl_bind        *bind,
    evpl_notify_callback_t  *notify_callback,
    evpl_segment_callback_t *segment_callback,
    void                   **private_data,
    void                    *arg)
{
    struct worker *worker = arg;
    struct conn   *conn   = worker->rig->pending;

    (void) evpl;
    (void) segment_callback;

    CHECK(conn && !conn->server);
    conn->server     = bind;
    conn->worker     = worker->id;
    *notify_callback = server_notify;
    *private_data    = conn;
} /* rig_attach_callback */

/*
 * The test pumps its loops by hand with a sleep between passes.  A loop in
 * poll mode, which io_uring activity puts it in, reads doorbells only every
 * poll_iterations passes, so a queued connection would wait about a second.
 */
static struct evpl *
loop(void)
{
    struct evpl_thread_config *config = evpl_thread_config_init();

    evpl_thread_config_set_wait_ms(config, 0);
    evpl_thread_config_set_poll_mode(config, 0);
    return evpl_create(config);
} /* loop */

static void
rig_pump(struct rig *rig)
{
    evpl_continue(rig->client);
    for (int i = 0; i < rig->num_workers; i++) {
        if (rig->worker[i].evpl) {
            evpl_continue(rig->worker[i].evpl);
        }
    }
    evpl_sleep_us(1000);
} /* rig_pump */

#define PUMP_UNTIL(rig, cond) \
        do { \
            for (int pump_i = 0; pump_i < WAIT_MS && !(cond); pump_i++) { \
                rig_pump(rig); \
            } \
            CHECK(cond); \
        } while (0)

static void
rig_attach(
    struct rig *rig,
    int         id)
{
    struct worker *worker = &rig->worker[id];

    worker->rig     = rig;
    worker->id      = id;
    worker->evpl    = loop();
    worker->binding = evpl_listener_attach(worker->evpl, rig->listener,
                                           rig_attach_callback, worker);
} /* rig_attach */

static void
rig_init(
    struct rig *rig,
    const char *policy,
    int         workers)
{
    memset(rig, 0, sizeof(*rig));
    rig->listener = evpl_listener_create();
    if (policy) {
        CHECK(evpl_listener_set_placement(rig->listener, policy) == 0);
    }
    rig->client      = loop();
    rig->num_workers = workers;
    for (int i = 0; i < workers; i++) {
        rig_attach(rig, i);
    }
} /* rig_init */

static void
rig_open(
    struct rig           *rig,
    struct conn          *conn,
    enum evpl_protocol_id protocol,
    struct evpl_endpoint *endpoint)
{
    memset(conn, 0, sizeof(*conn));
    rig->pending = conn;
    conn->client = evpl_connect(rig->client, protocol, NULL, endpoint,
                                client_notify, NULL, conn);
    CHECK(conn->client);
    PUMP_UNTIL(rig, conn->server && conn->connected);
} /* rig_open */

/* Returns once the server side has processed the close. */
static void
rig_close(
    struct rig  *rig,
    struct conn *conn)
{
    evpl_close(rig->client, conn->client);
    PUMP_UNTIL(rig, conn->client_gone && conn->server_gone);
} /* rig_close */

static void
rig_destroy(struct rig *rig)
{
    if (rig->listener) {
        evpl_listener_destroy(rig->listener);
    }
    for (int i = 0; i < rig->num_workers; i++) {
        if (rig->worker[i].evpl) {
            evpl_destroy(rig->worker[i].evpl);
        }
    }
    evpl_destroy(rig->client);
} /* rig_destroy */

/* The default still takes the workers in turn, whatever closes. */
static void
test_default_order(void)
{
    struct rig            rig;
    struct conn           conn[8];
    struct evpl_endpoint *endpoint = evpl_endpoint_create_inproc("placement-rr");

    rig_init(&rig, NULL, 3);
    CHECK(rig.listener->placement == NULL);
    CHECK(evpl_listen(rig.listener, EVPL_STREAM_INPROC, endpoint) == 0);

    for (int i = 0; i < 5; i++) {
        rig_open(&rig, &conn[i], EVPL_STREAM_INPROC, endpoint);
        CHECK(conn[i].worker == i % 3);
    }
    rig_close(&rig, &conn[0]);
    rig_open(&rig, &conn[5], EVPL_STREAM_INPROC, endpoint);
    CHECK(conn[5].worker == 2);

    for (int i = 1; i < 6; i++) {
        rig_close(&rig, &conn[i]);
    }
    rig_destroy(&rig);
    evpl_endpoint_close(endpoint);
} /* test_default_order */

static void
test_api(void)
{
    struct rig            rig;
    struct evpl_listener *listener;
    struct evpl_endpoint *endpoint = evpl_endpoint_create_inproc("placement-api");

    CHECK(strcmp(evpl_listener_placement_name(0), "round_robin") == 0);
    CHECK(strcmp(evpl_listener_placement_name(1), "client_balanced") == 0);
    CHECK(evpl_listener_placement_name(2) == NULL);
    CHECK(evpl_listener_placement_is_valid("round_robin"));
    CHECK(evpl_listener_placement_is_valid("client_balanced"));
    CHECK(!evpl_listener_placement_is_valid("bogus"));
    CHECK(!evpl_listener_placement_is_valid(NULL));

    listener = evpl_listener_create();
    CHECK(evpl_listener_set_placement(listener, "bogus") == EINVAL);
    CHECK(evpl_listener_set_placement(listener, NULL) == EINVAL);
    CHECK(evpl_listener_set_placement(listener, "client_balanced") == 0);
    CHECK(evpl_listener_set_placement(listener, "round_robin") == 0);
    CHECK(evpl_listener_set_placement(listener, "client_balanced") == 0);
    CHECK(evpl_listen(listener, EVPL_STREAM_INPROC, endpoint) == 0);
    CHECK(evpl_listener_set_placement(listener, "round_robin") == EBUSY);
    evpl_listener_destroy(listener);

    rig_init(&rig, NULL, 1);
    CHECK(evpl_listener_set_placement(rig.listener, "client_balanced") == EBUSY);
    evpl_listener_detach(rig.worker[0].evpl, rig.worker[0].binding);
    CHECK(evpl_listener_set_placement(rig.listener, "client_balanced") == EBUSY);
    rig_destroy(&rig);

    evpl_endpoint_close(endpoint);
} /* test_api */

static void
test_tcp(
    enum evpl_protocol_id protocol,
    int                   port)
{
    struct rig            rig;
    struct conn           a[8], b[4];
    struct evpl_endpoint *v4 = evpl_endpoint_create("127.0.0.1", port);
    struct evpl_endpoint *v6 = evpl_endpoint_create("::1", port + 1);
    int                   have_v6, live[4] = { 0 };

    rig_init(&rig, "client_balanced", 4);
    CHECK(evpl_listen(rig.listener, protocol, v4) == 0);
    have_v6 = evpl_listen(rig.listener, protocol, v6) == 0;

    for (int i = 0; i < 8; i++) {
        rig_open(&rig, &a[i], protocol, v4);
        live[a[i].worker]++;
    }
    for (int i = 0; i < 4; i++) {
        CHECK(live[i] == 2);
    }
    /* The peer's address was known when the connection was placed. */
    check_stats(rig.listener->placement, 8, 1);

    if (have_v6) {
        int seen[4] = { 0 };

        for (int i = 0; i < 4; i++) {
            rig_open(&rig, &b[i], protocol, v6);
            seen[b[i].worker]++;
        }
        check_even(seen, 4);
        check_stats(rig.listener->placement, 12, 2);
        for (int i = 0; i < 4; i++) {
            rig_close(&rig, &b[i]);
        }
    } else {
        fprintf(stderr, "no IPv6 loopback: second client not tested\n");
    }

    /* Close then reconnect returns to the freed worker.  Newest first, so
     * that plain rotation would pick a different one. */
    for (int i = 7; i >= 0; i--) {
        int worker = a[i].worker;

        rig_close(&rig, &a[i]);
        rig_open(&rig, &a[i], protocol, v4);
        CHECK(a[i].worker == worker);
    }

    /* The place is given back by evpl_close() itself, once. */
    evpl_close(rig.worker[a[0].worker].evpl, a[0].server);
    check_stats(rig.listener->placement, 7, 1);
    evpl_close(rig.worker[a[0].worker].evpl, a[0].server);
    check_stats(rig.listener->placement, 7, 1);
    PUMP_UNTIL(&rig, a[0].server_gone && a[0].client_gone);

    for (int i = 1; i < 8; i++) {
        rig_close(&rig, &a[i]);
    }
    check_stats(rig.listener->placement, 0, 0);
    rig_destroy(&rig);
    evpl_endpoint_close(v4);
    evpl_endpoint_close(v6);
} /* test_tcp */

/* Chimera's shutdown order: listener, then workers detach, then connections
 * close. */
static void
test_outlive_listener(void)
{
    struct rig             rig;
    struct conn            conn[6];
    struct evpl_placement *placement;
    struct evpl_endpoint  *endpoint = evpl_endpoint_create("127.0.0.1", 8712);

    rig_init(&rig, "client_balanced", 3);
    CHECK(evpl_listen(rig.listener, EVPL_STREAM_SOCKET_TCP, endpoint) == 0);
    for (int i = 0; i < 6; i++) {
        rig_open(&rig, &conn[i], EVPL_STREAM_SOCKET_TCP, endpoint);
    }
    placement = rig.listener->placement;

    evpl_listener_destroy(rig.listener);
    rig.listener = NULL;
    for (int i = 0; i < 3; i++) {
        evpl_listener_detach(rig.worker[i].evpl, rig.worker[i].binding);
    }
    check_stats(placement, 6, 1);
    for (int i = 0; i < 5; i++) {
        rig_close(&rig, &conn[i]);
    }
    check_stats(placement, 1, 1);
    /* The last close frees the state; LeakSanitizer checks that it does. */
    rig_close(&rig, &conn[5]);

    rig_destroy(&rig);
    evpl_endpoint_close(endpoint);
} /* test_outlive_listener */

/* A connection still queued for a worker that detaches is uncounted. */
static void
test_discard(void)
{
    struct rig            rig;
    struct conn           conn, again;
    struct evpl          *worker;
    struct evpl_endpoint *endpoint = evpl_endpoint_create("127.0.0.1", 8713);
    int                   queued   = 0;

    rig_init(&rig, "client_balanced", 1);
    CHECK(evpl_listen(rig.listener, EVPL_STREAM_SOCKET_TCP, endpoint) == 0);
    worker = rig.worker[0].evpl;

    memset(&conn, 0, sizeof(conn));
    CHECK(evpl_connect(rig.client, EVPL_STREAM_SOCKET_TCP, NULL, endpoint,
                       client_notify, NULL, &conn));
    for (int i = 0; i < WAIT_MS && !queued; i++) {
        evpl_mutex_lock(&worker->lock);
        queued = worker->connect_requests != NULL;
        evpl_mutex_unlock(&worker->lock);
        evpl_sleep_us(1000);
    }
    CHECK(queued);
    check_stats(rig.listener->placement, 1, 1);

    evpl_listener_detach(worker, rig.worker[0].binding);
    PUMP_UNTIL(&rig, conn.client_gone);
    check_stats(rig.listener->placement, 0, 0);

    rig.num_workers = 2;
    rig_attach(&rig, 1);
    rig_open(&rig, &again, EVPL_STREAM_SOCKET_TCP, endpoint);
    CHECK(again.worker == 1);
    check_stats(rig.listener->placement, 1, 1);
    rig_close(&rig, &again);

    rig_destroy(&rig);
    evpl_endpoint_close(endpoint);
} /* test_discard */

/* ------------------------------------------------------------------------- */
/* Worker threads closing while the listener thread accepts                   */
/* ------------------------------------------------------------------------- */

#define THREAD_CONNS 400

static atomic_int accepted;

struct threaded_worker {
    struct evpl_listener         *listener;
    struct evpl_listener_binding *binding;
};

static void
threaded_server_notify(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data)
{
    (void) evpl;
    (void) bind;
    (void) notify;
    (void) private_data;
} /* threaded_server_notify */

static void
threaded_attach_callback(
    struct evpl             *evpl,
    struct evpl_bind        *bind,
    evpl_notify_callback_t  *notify_callback,
    evpl_segment_callback_t *segment_callback,
    void                   **private_data,
    void                    *arg)
{
    (void) evpl;
    (void) bind;
    (void) segment_callback;
    (void) private_data;
    (void) arg;

    *notify_callback = threaded_server_notify;
    atomic_fetch_add(&accepted, 1);
} /* threaded_attach_callback */

static void *
threaded_init(
    struct evpl *evpl,
    void        *private_data)
{
    struct threaded_worker *worker = private_data;

    worker->binding = evpl_listener_attach(evpl, worker->listener,
                                           threaded_attach_callback, NULL);
    return worker;
} /* threaded_init */

static void
threaded_shutdown(
    struct evpl *evpl,
    void        *private_data)
{
    struct threaded_worker *worker = private_data;

    evpl_listener_detach(evpl, worker->binding);
} /* threaded_shutdown */

static void
churn_notify(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data)
{
    if (notify->notify_type == EVPL_NOTIFY_CONNECTED) {
        evpl_close(evpl, bind);
    } else if (notify->notify_type == EVPL_NOTIFY_DISCONNECTED) {
        (*(int *) private_data)++;
    }
} /* churn_notify */

static void
test_threaded_churn(void)
{
    struct evpl_listener  *listener = evpl_listener_create();
    struct evpl_endpoint  *endpoint = evpl_endpoint_create("127.0.0.1", 8714);
    struct evpl           *client   = loop();
    struct evpl_thread    *thread[4];
    struct threaded_worker worker[4];
    uint32_t               connections = 1, clients = 1;
    int                    slots, gone = 0, started = 0;

    CHECK(evpl_listener_set_placement(listener, "client_balanced") == 0);
    for (int i = 0; i < 4; i++) {
        worker[i].listener = listener;
        thread[i]          = evpl_thread_create(NULL, threaded_init,
                                                threaded_shutdown, &worker[i]);
    }
    CHECK(evpl_listen(listener, EVPL_STREAM_SOCKET_TCP, endpoint) == 0);

    for (int i = 0; i < WAIT_MS * 2; i++) {
        while (started < THREAD_CONNS && started - gone < 32) {
            CHECK(evpl_connect(client, EVPL_STREAM_SOCKET_TCP, NULL, endpoint,
                               churn_notify, NULL, &gone));
            started++;
        }
        evpl_continue(client);
        evpl_placement_stats(listener->placement, &connections, &clients, &slots);
        if (gone == THREAD_CONNS && atomic_load(&accepted) == THREAD_CONNS &&
            !connections) {
            break;
        }
        evpl_sleep_us(500);
    }
    CHECK(gone == THREAD_CONNS);
    CHECK(atomic_load(&accepted) == THREAD_CONNS);
    CHECK(connections == 0 && clients == 0 && slots == 4);

    evpl_listener_destroy(listener);
    for (int i = 0; i < 4; i++) {
        evpl_thread_destroy(thread[i]);
    }
    evpl_destroy(client);
    evpl_endpoint_close(endpoint);
} /* test_threaded_churn */

int
main(
    int   argc,
    char *argv[])
{
    test_evpl_config();

    if (argc > 1 && strcmp(argv[1], "io_uring") == 0) {
        test_tcp(EVPL_STREAM_IO_URING_TCP, 8720);
        return 0;
    }

    test_spread();
    test_lockstep(2);
    test_lockstep(4);
    test_reopen();
    test_many_clients();
    test_keys();
    test_growth();
    test_detach();
    test_threads();

    test_api();
    test_default_order();
    test_tcp(EVPL_STREAM_SOCKET_TCP, 8710);
    test_outlive_listener();
    test_discard();
    test_threaded_churn();

    return 0;
} /* main */
