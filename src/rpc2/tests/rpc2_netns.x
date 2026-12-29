/*
 * SPDX-FileCopyrightText: 2026 Ben Jarvis
 * SPDX-License-Identifier: BSD-3-Clause
 */

/* The NULL procedure only: rpc2_netns.c calls it in both directions over a
 * connection, the client to the server and the server back to the client. */
program NETNS_PROGRAM {
    version NETNS_V1 {
        void PING(void) = 0;
    } = 1;
} = 45;
