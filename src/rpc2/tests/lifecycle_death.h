// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once

/*
 * Run a scenario in a child process that is expected to abort.  ctest fails a
 * test killed by a signal whatever its output, so the scenario cannot run in
 * the test process itself.  The child inherits stderr, so the abort message
 * reaches ctest, where PASS_REGULAR_EXPRESSION matches it.  Returns 0 when the
 * child died of SIGABRT.  POSIX only.
 */

#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static inline int
lc_expect_abort(int ( *scenario )(void))
{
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
        /* A library may have installed a SIGABRT handler that turns an abort
         * into a plain exit; restore the default so the parent sees the
         * child die of SIGABRT. */
        signal(SIGABRT, SIG_DFL);
        /* A hung child must not outlive ctest's own timeout. */
        alarm(20);
        _exit(scenario());
    }

    if (waitpid(child, &status, 0) != child) {
        perror("waitpid");
        return 1;
    }

    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT) {
        fprintf(stderr, "child aborted\n");
        return 0;
    }

    if (WIFSIGNALED(status)) {
        fprintf(stderr, "FAIL: child died of signal %d, expected SIGABRT\n",
                WTERMSIG(status));
    } else {
        fprintf(stderr, "FAIL: child did not abort (exited with status %d)\n",
                WEXITSTATUS(status));
    }
    return 1;
} /* lc_expect_abort */
