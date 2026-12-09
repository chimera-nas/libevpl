// SPDX-FileCopyrightText: 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once

#include "core/event.h"
#include "core/evpl.h"
#include "core/logging.h"

/* Queue an event on this pass's active list, growing it rather than writing
 * past the end: any number of events may become ready before the loop next
 * runs.  The dispatch loop re-reads the list by index after every callback, so
 * growing it from inside one is safe. */
static inline void
evpl_event_queue_active(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    if (evpl->num_active_events == evpl->max_active_events) {
        evpl->max_active_events *= 2;
        evpl->active_events      = evpl_realloc(evpl->active_events,
                                                evpl->max_active_events *
                                                sizeof(struct evpl_event *));
    }

    evpl->active_events[evpl->num_active_events++] = event;
} /* evpl_event_queue_active */

static inline void
evpl_event_read_interest(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    evpl_core_assert(evpl == event->owner);
    if (!(event->flags & (EVPL_READ_INTEREST | EVPL_WRITE_INTEREST))) {
        evpl->num_enabled_events++;
    }

    event->flags |= EVPL_READ_INTEREST;

    if ((event->flags & EVPL_READ_READY) == EVPL_READ_READY &&
        !(event->flags & EVPL_ACTIVE)) {

        event->flags |= EVPL_ACTIVE;

        evpl_event_queue_active(evpl, event);
        evpl_external_wake(evpl);
    }

} /* evpl_event_read_interest */

static inline void
evpl_event_read_disinterest(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    evpl_core_assert(evpl == event->owner);
    if ((event->flags & (EVPL_READ_INTEREST | EVPL_WRITE_INTEREST)) == EVPL_READ_INTEREST) {
        evpl->num_enabled_events--;
    }

    event->flags &= ~EVPL_READ_INTEREST;
} /* evpl_event_read_disinterest */

static inline void
evpl_event_write_interest(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    evpl_core_assert(evpl == event->owner);

    if (!(event->flags & (EVPL_READ_INTEREST | EVPL_WRITE_INTEREST))) {
        evpl->num_enabled_events++;
    }

    event->flags |= EVPL_WRITE_INTEREST;

    if ((event->flags & EVPL_WRITE_READY) == EVPL_WRITE_READY &&
        !(event->flags & EVPL_ACTIVE)) {

        event->flags |= EVPL_ACTIVE;

        evpl_event_queue_active(evpl, event);
        evpl_external_wake(evpl);
    }

} /* evpl_event_write_interest */

static inline void
evpl_event_write_disinterest(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    evpl_core_assert(evpl == event->owner);
    if ((event->flags & (EVPL_READ_INTEREST | EVPL_WRITE_INTEREST)) == EVPL_WRITE_INTEREST) {
        evpl->num_enabled_events--;
    }

    event->flags &= ~EVPL_WRITE_INTEREST;

} /* evpl_event_write_disinterest */

static inline void
evpl_event_mark_readable(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    evpl_core_assert(evpl == event->owner);

    event->flags |= EVPL_READABLE;

    if ((event->flags & EVPL_READ_READY) == EVPL_READ_READY &&
        !(event->flags & EVPL_ACTIVE)) {

        event->flags |= EVPL_ACTIVE;

        evpl_event_queue_active(evpl, event);
        evpl_external_wake(evpl);
    }
} /* evpl_event_mark_readable */

static inline void
evpl_event_mark_unreadable(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    evpl_core_assert(evpl == event->owner);

    event->flags &= ~EVPL_READABLE;
} /* evpl_event_mark_unreadable */

static inline void
evpl_event_mark_writable(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    evpl_core_assert(evpl == event->owner);

    event->flags |= EVPL_WRITABLE;

    if ((event->flags & EVPL_WRITE_READY) == EVPL_WRITE_READY &&
        !(event->flags & EVPL_ACTIVE)) {

        event->flags |= EVPL_ACTIVE;

        evpl_event_queue_active(evpl, event);
        evpl_external_wake(evpl);
    }

} /* evpl_event_mark_writable */

static inline void
evpl_event_mark_unwritable(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    evpl_core_assert(evpl == event->owner);

    event->flags &= ~EVPL_WRITABLE;
} /* evpl_event_mark_unwritable */

static inline void
evpl_event_mark_error(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    evpl_core_assert(evpl == event->owner);

    event->flags |= EVPL_ERROR;

    if (!(event->flags & EVPL_ACTIVE)) {
        event->flags |= EVPL_ACTIVE;
        evpl_event_queue_active(evpl, event);
        evpl_external_wake(evpl);
    }

} /* evpl_event_mark_error */