# SPDX-FileCopyrightText: 2024 - 2025 Ben Jarvis
#
# SPDX-License-Identifier: LGPL-2.1-only

# Include path for test_common.h
include_directories(${LIBEVPL_SOURCE_DIR}/src/tests)

# Custom macro for RPC2 tests that need both client and server code
# This builds an executable that can be run with different protocols
macro(unit_test_rpc2 test_name xdr_file)
    set(sources ${ARGN})

    set(XDR_C ${CMAKE_CURRENT_BINARY_DIR}/${test_name}_xdr.c)
    set(XDR_H ${CMAKE_CURRENT_BINARY_DIR}/${test_name}_xdr.h)
    set(XDR_X ${CMAKE_CURRENT_SOURCE_DIR}/${xdr_file})

    # Generate both server (-r) and client (-c) code
    add_custom_command(
        OUTPUT ${XDR_C} ${XDR_H}
        COMMAND ${XDRZCC} -r ${XDR_X} ${XDR_C} ${XDR_H}
        DEPENDS ${xdr_file} ${XDRZCC}
        COMMENT "Compiling ${xdr_file} with server and client support"
    )

    set_source_files_properties(
        ${XDR_C} PROPERTIES COMPILE_OPTIONS "${EVPL_XDR_WARNING_FLAGS}"
    )

    include_directories(${CMAKE_CURRENT_BINARY_DIR})

    add_executable(evpl_rpc2_${test_name} ${sources} ${XDR_C} ${XDR_H})
    target_link_libraries(evpl_rpc2_${test_name} evpl_rpc2 evpl)
    if(HAVE_SPDK)
        target_link_libraries(evpl_rpc2_${test_name} ${SPDK_LINK_TARGETS})
    endif()

    # Set the first source for TEST_FILE environment variable
    list(GET sources 0 first_source)
    set(RPC2_TEST_EXE_${test_name} $<TARGET_FILE:evpl_rpc2_${test_name}>)
    set(RPC2_TEST_SRC_${test_name} ${CMAKE_CURRENT_SOURCE_DIR}/${first_source})
    set_target_properties(evpl_rpc2_${test_name} PROPERTIES
        TEST_FILE ${RPC2_TEST_SRC_${test_name}})
endmacro()

# Add a test instance for a specific protocol, once per event-loop core
# mechanism compiled into this build.  Mirrors the shared macros in
# src/CMakeLists.txt: under network namespaces each instance is isolated, and
# without them they run directly but share the "evpl_net" resource lock so no
# two ever hold a listening port at the same time.
macro(unit_test_rpc2_instance test_name protocol port)
    foreach(mech ${EVPL_MECHANISMS})
        set(_test libevpl/rpc2/${test_name}_${protocol}_${mech})

        if(LIBEVPL_NETNS_TESTING)
            add_test(NAME ${_test}
                     COMMAND ${LIBEVPL_SOURCE_DIR}/scripts/netns_test_wrapper.sh
                             ${RPC2_TEST_EXE_${test_name}} -r ${protocol} -p ${port})

            set_tests_properties(${_test} PROPERTIES
                ENVIRONMENT "TEST_FILE=${RPC2_TEST_SRC_${test_name}};EVPL_TEST_CORE_MECH=${mech}"
                TIMEOUT 10)
        else()
            add_test(NAME ${_test}
                     COMMAND ${RPC2_TEST_EXE_${test_name}} -r ${protocol} -p ${port})

            set_tests_properties(${_test} PROPERTIES
                RESOURCE_LOCK evpl_net
                ENVIRONMENT "TEST_FILE=${RPC2_TEST_SRC_${test_name}};EVPL_TEST_CORE_MECH=${mech}"
                TIMEOUT 10)
        endif()
    endforeach()
endmacro()

# As unit_test_rpc2_instance, but the instance carries extra arguments and so
# needs a name of its own -- one binary driven several ways, where a bare
# per-protocol name would collide.
macro(unit_test_rpc2_instance_args inst_name protocol port bin_name)
    foreach(mech ${EVPL_MECHANISMS})
        set(_test libevpl/rpc2/${inst_name}_${protocol}_${mech})

        if(LIBEVPL_NETNS_TESTING)
            add_test(NAME ${_test}
                     COMMAND ${LIBEVPL_SOURCE_DIR}/scripts/netns_test_wrapper.sh
                             ${RPC2_TEST_EXE_${bin_name}} -r ${protocol}
                             -p ${port} ${ARGN})
        else()
            add_test(NAME ${_test}
                     COMMAND ${RPC2_TEST_EXE_${bin_name}} -r ${protocol}
                             -p ${port} ${ARGN})
        endif()

        set_tests_properties(${_test} PROPERTIES
            SKIP_RETURN_CODE 77
            RESOURCE_LOCK evpl_net
            ENVIRONMENT "TEST_FILE=${RPC2_TEST_SRC_${bin_name}};EVPL_TEST_CORE_MECH=${mech}"
            TIMEOUT 30)
    endforeach()
endmacro()

# As unit_test_rpc2_instance_named, but the instance carries extra arguments
# and so needs a name of its own -- one binary driven several ways over a
# name-addressed transport, where a bare per-protocol name would collide.
macro(unit_test_rpc2_instance_named_args inst_name protocol bin_name)
    foreach(mech ${EVPL_MECHANISMS})
        set(_test libevpl/rpc2/${inst_name}_${protocol}_${mech})

        add_test(NAME ${_test}
                 COMMAND ${RPC2_TEST_EXE_${bin_name}} -r ${protocol} -p 0 ${ARGN})

        set_tests_properties(${_test} PROPERTIES
            SKIP_RETURN_CODE 77
            ENVIRONMENT "TEST_FILE=${RPC2_TEST_SRC_${bin_name}};EVPL_TEST_CORE_MECH=${mech};EVPL_TEST_SOCKET_DIR=${EVPL_TEST_SOCKET_DIR}"
            TIMEOUT 30)
    endforeach()
endmacro()

# As unit_test_rpc2_instance, but for a transport that names its peer rather
# than addressing it -- AF_UNIX or inproc.  Neither contends for a port, so
# neither needs a network namespace or the shared "evpl_net" lock, and both run
# fully in parallel including where CAP_NET_ADMIN is unavailable.  The port
# argument is accepted and ignored; the name comes from test_address().
macro(unit_test_rpc2_instance_named test_name protocol)
    foreach(mech ${EVPL_MECHANISMS})
        set(_test libevpl/rpc2/${test_name}_${protocol}_${mech})

        add_test(NAME ${_test}
                 COMMAND ${RPC2_TEST_EXE_${test_name}} -r ${protocol} -p 0)

        set_tests_properties(${_test} PROPERTIES
            ENVIRONMENT "TEST_FILE=${RPC2_TEST_SRC_${test_name}};EVPL_TEST_CORE_MECH=${mech};EVPL_TEST_SOCKET_DIR=${EVPL_TEST_SOCKET_DIR}"
            TIMEOUT 10)
    endforeach()
endmacro()

# Real-Kerberos RPCSEC_GSS: the conformance cases signed by an actual
# mechanism rather than by the deterministic stub.  Needs MIT krb5 -- both the
# GSSAPI library and the ticket-minting entry points krb5_local.c uses -- and
# is simply not registered without it, so a host with no krb5 builds and runs
# everything else as before.
#
# On macOS krb5 is keg-only, so its pkgconfig has to be pointed at explicitly;
# the system gssapi there is Heimdal, which is not what this wants.
if(APPLE)
    set(ENV{PKG_CONFIG_PATH}
        "${HOMEBREW_PREFIX}/opt/krb5/lib/pkgconfig:$ENV{PKG_CONFIG_PATH}")
endif()

find_package(PkgConfig QUIET)

if(PkgConfig_FOUND)
    pkg_check_modules(KRB5_GSSAPI QUIET krb5-gssapi krb5)
endif()

if(KRB5_GSSAPI_FOUND)
    message(STATUS "RPC2 krb5 conformance enabled (krb5 ${KRB5_GSSAPI_VERSION})")
else()
    if(EVPL_REQUIRE_KRB5_MBT)
        message(FATAL_ERROR "EVPL_REQUIRE_KRB5_MBT requires MIT krb5 development libraries")
    endif()
    message(STATUS "RPC2 krb5 conformance disabled (no MIT krb5)")
endif()

# As unit_test_rpc2_instance, but names the instance after the auth flavor it
# drives and passes the flag that selects it.  The flavors are separate ctest
# instances rather than one run that loops, so a failure names the mechanism
# and one flavor going missing on a host does not hide the others.
macro(unit_test_rpc2_instance_flavor test_name protocol port flavor flag)
    foreach(mech ${EVPL_MECHANISMS})
        set(_test libevpl/rpc2/${test_name}_${flavor}_${protocol}_${mech})

        add_test(NAME ${_test}
                 COMMAND ${RPC2_TEST_EXE_${test_name}} -r ${protocol}
                         -p ${port} ${flag})

        set_tests_properties(${_test} PROPERTIES
            RESOURCE_LOCK evpl_net
            ENVIRONMENT "TEST_FILE=${RPC2_TEST_SRC_${test_name}};EVPL_TEST_CORE_MECH=${mech}"
            SKIP_RETURN_CODE 77
            TIMEOUT 30)
    endforeach()
endmacro()

# Build RPC2 test executables
unit_test_rpc2(hello_world hello_world.x hello_world.c)
unit_test_rpc2(builtin_bool builtin_bool.x builtin_bool.c)
unit_test_rpc2(rdma_ddp rdma_ddp.x rdma_ddp.c)
unit_test_rpc2(multifrag hello_world.x multifrag.c)
unit_test_rpc2(client_xid hello_world.x client_xid.c)
unit_test_rpc2(server_discard hello_world.x server_discard.c)
unit_test_rpc2(server_late_reply hello_world.x server_late_reply.c)
unit_test_rpc2(server_request_end hello_world.x server_request_end.c)
unit_test_rpc2(server_conn_closing hello_world.x server_conn_closing.c)
unit_test_rpc2(server_inspect hello_world.x server_inspect.c)
# These two use POSIX threads, setenv and nanosleep, so they are not built on Windows.
if(NOT WIN32)
unit_test_rpc2(server_gss_reap hello_world.x server_gss_reap.c gss_stub.c)
unit_test_rpc2(server_gss_reap_mt hello_world.x server_gss_reap_mt.c gss_stub.c)
unit_test_rpc2(server_gss_narrow hello_world.x server_gss_narrow.c gss_stub.c)
endif()

# The queue depth series is named by thread and shared by the contexts on it.
unit_test(rpc2 queue_depth_names queue_depth_names.c)
target_link_libraries(rpc2_queue_depth_names evpl_rpc2)
unit_test_rpc2(server_read_disconnect rdma_ddp.x server_read_disconnect.c)
unit_test_rpc2(close_listen_read rdma_ddp.x rpc2_close_listen_read.c)

# An rpc2 server listening inside named network namespaces under /run/netns,
# with a label on each listen, and a client connecting inside one.  Like
# src/core/tests/netns_listen.c the test puts itself in a network and a mount
# namespace of its own before it binds anything, so it is registered without
# the netns wrapper and needs no port lock.  Creating namespaces needs root;
# the test exits 77 when it cannot, which ctest reports as skipped.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    unit_test_rpc2(rpc2_netns rpc2_netns.x rpc2_netns.c)
    add_test(NAME libevpl/rpc2/rpc2_netns COMMAND $<TARGET_FILE:evpl_rpc2_rpc2_netns>)
    set_tests_properties(libevpl/rpc2/rpc2_netns PROPERTIES
        SKIP_RETURN_CODE 77
        TIMEOUT 60
        ENVIRONMENT "TEST_FILE=${CMAKE_CURRENT_SOURCE_DIR}/rpc2_netns.c")
endif()

# Client-side RPCSEC_GSS.  Needs a real mechanism -- the whole point is that
# the initiator and the acceptor are not the same few lines of test code -- so
# it is registered only where krb5 is available, and skips (77) at runtime if
# the library is present but cannot mint a ticket.
if(KRB5_GSSAPI_FOUND)
    unit_test_rpc2(client_gss hello_world.x client_gss.c krb5_local.c)
    target_include_directories(evpl_rpc2_client_gss PRIVATE
                               ${KRB5_GSSAPI_INCLUDE_DIRS})
    target_link_directories(evpl_rpc2_client_gss PRIVATE
                            ${KRB5_GSSAPI_LIBRARY_DIRS})
    target_link_libraries(evpl_rpc2_client_gss ${KRB5_GSSAPI_LIBRARIES})

    # The same refusal for a call whose arguments left as a read chunk, which
    # needs a program with a zero-copy argument.
    unit_test_rpc2(client_gss_ddp rdma_ddp.x client_gss_ddp.c krb5_local.c)
    target_include_directories(evpl_rpc2_client_gss_ddp PRIVATE
                               ${KRB5_GSSAPI_INCLUDE_DIRS})
    target_link_directories(evpl_rpc2_client_gss_ddp PRIVATE
                            ${KRB5_GSSAPI_LIBRARY_DIRS})
    target_link_libraries(evpl_rpc2_client_gss_ddp ${KRB5_GSSAPI_LIBRARIES})
endif()

# Add test instances for STREAM_SOCKET_TCP
unit_test_rpc2_instance(hello_world STREAM_SOCKET_TCP 8100)
unit_test_rpc2_instance(builtin_bool STREAM_SOCKET_TCP 8101)
unit_test_rpc2_instance(rdma_ddp STREAM_SOCKET_TCP 8102)
# multifrag is TCP-only: RDMA bypasses rpc2_segment_callback entirely.
unit_test_rpc2_instance(multifrag STREAM_SOCKET_TCP 8103)
unit_test_rpc2_instance(client_xid STREAM_SOCKET_TCP 8104)
unit_test_rpc2_instance(server_discard STREAM_SOCKET_TCP 8105)
unit_test_rpc2_instance(server_late_reply STREAM_SOCKET_TCP 8108)
unit_test_rpc2_instance(server_request_end STREAM_SOCKET_TCP 8109)
unit_test_rpc2_instance(server_conn_closing STREAM_SOCKET_TCP 8120)
unit_test_rpc2_instance(server_inspect STREAM_SOCKET_TCP 8110)
if(NOT WIN32)
unit_test_rpc2_instance(server_gss_reap STREAM_SOCKET_TCP 8230)
unit_test_rpc2_instance(server_gss_reap_mt STREAM_SOCKET_TCP 8231)
unit_test_rpc2_instance(server_gss_narrow STREAM_SOCKET_TCP 8232)
endif()
# The reaping tests move the context clock forward instead of sleeping (see
# evpl_rpc2_gss_test_advance_clock); only the timer sweeps and the threaded
# churn use real time.  The single-thread test makes ~500 round trips, each a
# few event-loop passes, which is slow on the select backend on macOS, so the
# bound leaves room for that.
if(NOT WIN32)
foreach(mech ${EVPL_MECHANISMS})
    set_tests_properties(libevpl/rpc2/server_gss_reap_STREAM_SOCKET_TCP_${mech}
                         PROPERTIES TIMEOUT 120)
    set_tests_properties(libevpl/rpc2/server_gss_reap_mt_STREAM_SOCKET_TCP_${mech}
                         PROPERTIES TIMEOUT 120)
    set_tests_properties(libevpl/rpc2/server_gss_narrow_STREAM_SOCKET_TCP_${mech}
                         PROPERTIES TIMEOUT 120)
endforeach()
endif()

# One instance per service: the credential and verifier are common to all
# three, but what rides on top of them is not, so a failure should name which.
if(KRB5_GSSAPI_FOUND)
    unit_test_rpc2_instance_args(client_gss_none STREAM_SOCKET_TCP 8210
                                 client_gss -s none)
    unit_test_rpc2_instance_args(client_gss_integrity STREAM_SOCKET_TCP 8211
                                 client_gss -s integrity)
    unit_test_rpc2_instance_args(client_gss_privacy STREAM_SOCKET_TCP 8212
                                 client_gss -s privacy)

    # Over RPC-over-RDMA, krb5 is carried and krb5i / krb5p are refused: their
    # arguments are wrapped, and rpc2 does not carry a wrapped call there, so
    # creating such a context fails at the caller (-x) and no call is made
    # under it.  The server side of the same refusal is in the conformance
    # driver.
    unit_test_rpc2_instance_args(client_gss_none DATAGRAM_TCP_RDMA 8213
                                 client_gss -s none)
    unit_test_rpc2_instance_args(client_gss_integrity DATAGRAM_TCP_RDMA 8214
                                 client_gss -s integrity -x)
    unit_test_rpc2_instance_args(client_gss_privacy DATAGRAM_TCP_RDMA 8215
                                 client_gss -s privacy -x)
    unit_test_rpc2_instance_named_args(client_gss_none DATAGRAM_INPROC
                                       client_gss -s none)
    unit_test_rpc2_instance_named_args(client_gss_integrity DATAGRAM_INPROC
                                       client_gss -s integrity -x)
    unit_test_rpc2_instance_named_args(client_gss_privacy DATAGRAM_INPROC
                                       client_gss -s privacy -x)

    # A context made on one connection can be named in a call on another.
    # Made over a stream transport, where krb5i / krb5p are carried, and named
    # on an RPC-over-RDMA connection, where they are not, the call is refused
    # before it is sent and completed with EVPL_RPC2_REPLY_NOT_SENT.  -o names
    # the second transport; over TCP it listens on the port after -p.
    unit_test_rpc2_instance_args(client_gss_integrity_other DATAGRAM_TCP_RDMA
                                 8216 client_gss -s integrity
                                 -o STREAM_SOCKET_TCP)
    unit_test_rpc2_instance_args(client_gss_privacy_other DATAGRAM_TCP_RDMA
                                 8218 client_gss -s privacy
                                 -o STREAM_SOCKET_TCP)
    unit_test_rpc2_instance_named_args(client_gss_integrity_other
                                       DATAGRAM_INPROC client_gss -s integrity
                                       -o STREAM_INPROC)
    unit_test_rpc2_instance_named_args(client_gss_privacy_other
                                       DATAGRAM_INPROC client_gss -s privacy
                                       -o STREAM_INPROC)

    # And when the refused call carries a read chunk, the caller's buffer is
    # consumed exactly as a sent call consumes it.
    unit_test_rpc2_instance_args(client_gss_integrity_ddp DATAGRAM_TCP_RDMA
                                 8220 client_gss_ddp -s integrity
                                 -o STREAM_SOCKET_TCP)
    unit_test_rpc2_instance_args(client_gss_privacy_ddp DATAGRAM_TCP_RDMA
                                 8222 client_gss_ddp -s privacy
                                 -o STREAM_SOCKET_TCP)
    unit_test_rpc2_instance_named_args(client_gss_integrity_ddp
                                       DATAGRAM_INPROC client_gss_ddp
                                       -s integrity -o STREAM_INPROC)
    unit_test_rpc2_instance_named_args(client_gss_privacy_ddp
                                       DATAGRAM_INPROC client_gss_ddp
                                       -s privacy -o STREAM_INPROC)
endif()

# Add test instances for DATAGRAM_TCP_RDMA
unit_test_rpc2_instance(hello_world DATAGRAM_TCP_RDMA 8200)
unit_test_rpc2_instance(builtin_bool DATAGRAM_TCP_RDMA 8201)
unit_test_rpc2_instance(rdma_ddp DATAGRAM_TCP_RDMA 8202)

# A client that disconnects while the server reads its calls' chunks.  The
# TCP-emulated instance runs anywhere; the RDMA CM one needs Soft-RoCE or a
# device and runs in the RDMA lane, where -c also requires that the
# disconnect cut a read short.
unit_test_rpc2_instance(server_read_disconnect DATAGRAM_TCP_RDMA 8206)
if(HAVE_RDMACM AND EVPL_RDMA_TEST_IP)
    # Not unit_test_rpc2_instance: that runs every EVPL_MECHANISMS value inside
    # a network namespace, but this instance has a single mechanism and needs
    # the soft-RoCE address, which belongs to the host namespace.  The other
    # rdma-label tests (src/core/rdmacm/tests) likewise run without netns.
    # Most take -a ${EVPL_RDMA_TEST_IP} and use TIMEOUT 120, the RDMA lane's
    # allowance for connection setup over Soft-RoCE; receive_error,
    # dgram_resize and close_pending take no -a and read the address from the
    # environment; their timeouts are 20, 20 and 60.
    add_test(NAME libevpl/rpc2/server_read_disconnect_DATAGRAM_RDMACM_RC
             COMMAND $<TARGET_FILE:evpl_rpc2_server_read_disconnect>
                     -r DATAGRAM_RDMACM_RC -p 8207 -a ${EVPL_RDMA_TEST_IP} -c)
    set_tests_properties(libevpl/rpc2/server_read_disconnect_DATAGRAM_RDMACM_RC
        PROPERTIES LABELS rdma RESOURCE_LOCK evpl_net TIMEOUT 120
        ENVIRONMENT "TEST_FILE=${RPC2_TEST_SRC_server_read_disconnect};EVPL_TEST_RDMA_IP=${EVPL_RDMA_TEST_IP}")
endif()

# AF_UNIX.  rpc2 is transport-agnostic above the bind, so these mirror the
# STREAM_SOCKET_TCP set exactly; rdma_ddp is included for the same reason it is
# registered for TCP, to cover the path where the transport reports no RDMA and
# the chunks fall back to being carried inline.
if(NOT WIN32)
unit_test_rpc2_instance_named(hello_world STREAM_SOCKET_UNIX)
endif()
if(NOT WIN32)
unit_test_rpc2_instance_named(builtin_bool STREAM_SOCKET_UNIX)
endif()
if(NOT WIN32)
unit_test_rpc2_instance_named(rdma_ddp STREAM_SOCKET_UNIX)
endif()

# In-process transport.  DATAGRAM_INPROC is the point of the exercise: it puts
# rpc2's RDMA/DDP path under test with no RDMA hardware, and without
# TCP_RDMA's request/reply emulation standing in for one-sided operations.
# STREAM_INPROC covers the same programs over rpc2's stream framing instead.
#
# multifrag is absent from both deliberately: it hand-writes malformed RPC
# fragments into its own AF_INET socket, and neither transport gives it a
# descriptor to write to.
unit_test_rpc2_instance_named(hello_world DATAGRAM_INPROC)
unit_test_rpc2_instance_named(builtin_bool DATAGRAM_INPROC)
unit_test_rpc2_instance_named(rdma_ddp DATAGRAM_INPROC)
# A call still reading its RDMA chunk when its listen is closed is freed, not
# dispatched.  INPROC completes the read from a flush armed before the close,
# with status 0, which TCP-emulated RDMA never does once a close is pending.
unit_test_rpc2_instance_named(close_listen_read DATAGRAM_INPROC)

unit_test_rpc2_instance_named(hello_world STREAM_INPROC)
unit_test_rpc2_instance_named(client_xid STREAM_INPROC)
unit_test_rpc2_instance_named(server_discard STREAM_INPROC)
unit_test_rpc2_instance_named(server_late_reply STREAM_INPROC)
unit_test_rpc2_instance_named(server_request_end STREAM_INPROC)
unit_test_rpc2_instance_named(server_conn_closing STREAM_INPROC)

# Cross-thread calls abort.  Each mode forks a child that calls one API from a
# second thread, so POSIX only; passes on the abort message naming the API.
# Each entry is <mode>:<API name as printed in the abort message>.
if(NOT WIN32)
unit_test_rpc2(conn_owner_assert hello_world.x conn_owner_assert.c)

foreach(mode_api send_reply:evpl_rpc2_send_reply
                 discard:evpl_rpc2_discard_request
                 call:evpl_rpc2_call
                 client_disconnect:evpl_rpc2_client_disconnect
                 get_private_data:evpl_rpc2_conn_get_private_data
                 set_private_data:evpl_rpc2_conn_set_private_data
                 get_next_xid:evpl_rpc2_conn_get_next_xid
                 set_next_xid:evpl_rpc2_conn_set_next_xid
                 gss_client_create:evpl_rpc2_gss_client_create
                 visit_connections:evpl_rpc2_visit_connections
                 server_connection_count:evpl_rpc2_server_connection_count
                 get_application_tag:evpl_rpc2_conn_get_application_tag
                 set_application_tag:evpl_rpc2_conn_set_application_tag)
    string(REPLACE ":" ";" _parts ${mode_api})
    list(GET _parts 0 mode)
    list(GET _parts 1 api)
    unit_test_rpc2_instance_named_args(conn_owner_${mode} STREAM_INPROC
                                       conn_owner_assert -m ${mode})
    foreach(mech ${EVPL_MECHANISMS})
        set_tests_properties(libevpl/rpc2/conn_owner_${mode}_STREAM_INPROC_${mech}
            PROPERTIES PASS_REGULAR_EXPRESSION "${api} called off the owner thread"
                       FAIL_REGULAR_EXPRESSION "FAIL:|no abort")
    endforeach()
endforeach()

foreach(mode_api wrong_evpl_send_reply:evpl_rpc2_send_reply
                 wrong_evpl_discard:evpl_rpc2_discard_request)
    string(REPLACE ":" ";" _parts ${mode_api})
    list(GET _parts 0 mode)
    list(GET _parts 1 api)
    unit_test_rpc2_instance_named_args(conn_owner_${mode} STREAM_INPROC
                                       conn_owner_assert -m ${mode})
    foreach(mech ${EVPL_MECHANISMS})
        set_tests_properties(libevpl/rpc2/conn_owner_${mode}_STREAM_INPROC_${mech}
            PROPERTIES PASS_REGULAR_EXPRESSION
                       "${api} called with an evpl that does not own the connection"
                       FAIL_REGULAR_EXPRESSION "FAIL:|no abort")
    endforeach()
endforeach()
endif()

# Thread destroy with requests in flight.  The modes that expect an abort fork
# a child, so they are POSIX only; the others run everywhere.  warn, quiet,
# nolimit, nolimit_wrap and nolimit_repeat run on the virtual clock, so they
# take no real time; they and the death tests use the name-addressed
# in-process transport, which needs no port or namespace.
unit_test_rpc2(server_shutdown_drain hello_world.x server_shutdown_drain.c)
# detach_metric and two_servers register their own prometheus series.
target_link_libraries(evpl_rpc2_server_shutdown_drain prometheus-c)

unit_test_rpc2_instance_args(shutdown_drain_t60 STREAM_SOCKET_TCP 8121
                             server_shutdown_drain -m t60)
unit_test_rpc2_instance_named_args(shutdown_drain_t60 STREAM_INPROC
                                   server_shutdown_drain -m t60)
unit_test_rpc2_instance_named_args(shutdown_drain_t60 DATAGRAM_INPROC
                                   server_shutdown_drain -m t60)
unit_test_rpc2_instance_args(shutdown_drain_t60 DATAGRAM_TCP_RDMA 8208
                             server_shutdown_drain -m t60)
foreach(drain_mode warn nolimit nolimit_wrap nolimit_repeat quiet
                   detach_metric mixed two_servers zero_idle)
    unit_test_rpc2_instance_named_args(shutdown_drain_${drain_mode}
                                       STREAM_INPROC server_shutdown_drain
                                       -m ${drain_mode})
endforeach()
unit_test_rpc2_instance_named_args(shutdown_drain_quiet DATAGRAM_INPROC
                                   server_shutdown_drain -m quiet)
unit_test_rpc2_instance_named_args(shutdown_drain_mixed DATAGRAM_INPROC
                                   server_shutdown_drain -m mixed)

if(NOT WIN32)
# Each death test passes only on its abort message and fails on "FAIL:" (the
# child did not die of SIGABRT) or "no abort".  The abort message is the proof
# of the abort: a log line of the same words would leave the child waiting for
# its alarm, which the FAIL line reports.
#
# A mode whose abort comes before the drain starts, connect_in_drain and
# attached, passes extra FAIL alternatives that name the drain's own messages.
# If the abort it tests were softened to a log line, the drain would still
# abort on its deadline and the child would still die of SIGABRT; only a
# message the mode must never print tells the two apart.  The other death
# modes pass on those messages, so they cannot share the alternatives.
macro(shutdown_drain_death drain_mode message)
    foreach(protocol STREAM_INPROC DATAGRAM_INPROC)
        unit_test_rpc2_instance_named_args(shutdown_drain_${drain_mode}
                                           ${protocol} server_shutdown_drain
                                           -m ${drain_mode})
        foreach(mech ${EVPL_MECHANISMS})
            set_tests_properties(libevpl/rpc2/shutdown_drain_${drain_mode}_${protocol}_${mech}
                PROPERTIES
                PASS_REGULAR_EXPRESSION "${message}"
                FAIL_REGULAR_EXPRESSION
                    "still draining|FAIL:|no abort${ARGN}")
        endforeach()
    endforeach()
endmacro()

shutdown_drain_death(deadline
    "rpc2 thread [0-9]+ drain: connections or requests still held after 100 ms")
shutdown_drain_death(zero_held
    "rpc2 thread [0-9]+ drain: deadline passed: [1-9][0-9]* server requests in flight")
shutdown_drain_death(idle_conn
    "rpc2 thread [0-9]+ drain: deadline passed: 0 server requests in flight, [1-9][0-9]* open connections")
shutdown_drain_death(connect_in_drain
    "evpl_rpc2_client_connect on rpc2 thread [0-9]+ while it is being destroyed"
    "|still held|deadline passed")
shutdown_drain_death(attached
    "rpc2 thread [0-9]+ destroyed with a server still attached"
    "|still held|deadline passed")
endif()
unit_test_rpc2_instance_named(server_inspect STREAM_INPROC)
unit_test_rpc2_instance_named(builtin_bool STREAM_INPROC)
unit_test_rpc2_instance_named(rdma_ddp STREAM_INPROC)

# ---------------------------------------------------------------------------
# Model-based XDR/RPC2 conformance test
#
# The cases this test runs are generated from the Quint models in quint/ by a
# build step, so the traces and the resulting case table are build artifacts
# under the build tree rather than checked-in files that could drift from the
# models they came from.  That makes quint a build dependency, so the whole
# test is registered only when quint and python3 are both present; without
# them the rest of the suite builds and runs as normal.
# ---------------------------------------------------------------------------

find_program(QUINT_EXECUTABLE quint)
find_program(PYTHON3_EXECUTABLE NAMES python3 python)

if(EVPL_CONFORMANCE_CASES_DIR OR (NOT WIN32 AND QUINT_EXECUTABLE AND PYTHON3_EXECUTABLE))
    set(QUINT_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/quint)
    set(QUINT_WORK_DIR ${CMAKE_CURRENT_BINARY_DIR}/quint)
    if(EVPL_CONFORMANCE_CASES_DIR)
        set(QUINT_WORK_DIR ${EVPL_CONFORMANCE_CASES_DIR})
    endif()
    set(CONFORMANCE_CASES ${QUINT_WORK_DIR}/conformance_cases.h)

    if(NOT EVPL_CONFORMANCE_CASES_DIR)
    add_custom_command(
        OUTPUT ${CONFORMANCE_CASES}
        COMMAND ${QUINT_SRC_DIR}/generate_cases.sh
                ${QUINT_EXECUTABLE} ${PYTHON3_EXECUTABLE}
                ${QUINT_SRC_DIR} ${QUINT_WORK_DIR} ${CONFORMANCE_CASES}
        DEPENDS ${QUINT_SRC_DIR}/values.qnt
                ${QUINT_SRC_DIR}/defects.qnt
                ${QUINT_SRC_DIR}/itf_to_cases.py
                ${QUINT_SRC_DIR}/generate_cases.sh
        COMMENT "Generating RPC2 conformance cases from the Quint models"
        VERBATIM)
    endif()

    add_custom_target(conformance_cases DEPENDS ${CONFORMANCE_CASES})

    if(KRB5_GSSAPI_FOUND)
        unit_test_rpc2(conformance conformance.x conformance.c gss_stub.c
                       krb5_local.c)
    else()
        unit_test_rpc2(conformance conformance.x conformance.c gss_stub.c
                       krb5_local_none.c)
    endif()

    if(NOT WIN32)
        target_link_libraries(evpl_rpc2_conformance m)
    endif()

    if(KRB5_GSSAPI_FOUND)
        target_include_directories(evpl_rpc2_conformance PRIVATE
                                   ${KRB5_GSSAPI_INCLUDE_DIRS})
        target_link_directories(evpl_rpc2_conformance PRIVATE
                                ${KRB5_GSSAPI_LIBRARY_DIRS})
        target_link_libraries(evpl_rpc2_conformance ${KRB5_GSSAPI_LIBRARIES})
    endif()
    target_sources(evpl_rpc2_conformance PRIVATE ${CONFORMANCE_CASES})

    # The ERR_VERS check builds an RPC-over-RDMA transport header by hand, so
    # it needs the rpcrdma1 codec.  Compiled into the test rather than linked
    # from libevpl_rpc2 (which does not export it): a conformance test that
    # encoded with the same code it is checking would pass on any pair of
    # matching bugs.
    # Generated code, so it gets the same exemptions unit_test_rpc2 applies to
    # the XDR it generates itself.
    set_source_files_properties(
        ${CMAKE_CURRENT_BINARY_DIR}/../rpcrdma1_xdr.c PROPERTIES
        COMPILE_OPTIONS "${EVPL_XDR_WARNING_FLAGS}"
    )

    target_sources(evpl_rpc2_conformance PRIVATE
                   ${CMAKE_CURRENT_BINARY_DIR}/../rpcrdma1_xdr.c)
    target_include_directories(evpl_rpc2_conformance PRIVATE
                               ${CMAKE_CURRENT_BINARY_DIR}/..)
    target_include_directories(evpl_rpc2_conformance PRIVATE ${QUINT_WORK_DIR})

    unit_test_rpc2_instance(conformance STREAM_SOCKET_TCP 8104)

    # The same cases again, signed by real Kerberos instead of the stub.  Only
    # over TCP: what changes is who computes the MICs, not the transport, so
    # running it against every transport would buy nothing.  Skips (77) where
    # krb5 is absent or refuses to mint a realm.
    if(KRB5_GSSAPI_FOUND)
        unit_test_rpc2_instance_flavor(conformance STREAM_SOCKET_TCP 8106
                                       krb5 -k)

        # And again with the scattered MIC entry point withheld, so rpc2's
        # gathering fallback is exercised rather than left to whether the
        # host's krb5 happens to have the IOV extension.
        unit_test_rpc2_instance_flavor(conformance STREAM_SOCKET_TCP 8107
                                       krb5_gather -K)
    endif()

    # Also over RDMA-on-TCP: that transport needs no RDMA hardware or verbs but
    # does carry the RPC-over-RDMA framing, so it reaches the chunk-negotiation
    # and rdma_msg paths in rpc2.c that the stream transport never touches.  The
    # raw-socket defect phase self-skips there (record marking is stream-only).
    unit_test_rpc2_instance(conformance DATAGRAM_TCP_RDMA 8205)

    # The same models over the name-addressed transports.  Neither contends for
    # a port, so neither needs a network namespace or the shared lock: the
    # socket name test_address() derives carries the pid and lives under the
    # build tree, which is what makes these safe to run concurrently.
    #
    # AF_UNIX is a stream transport with a descriptor of its own, so it runs
    # the raw-socket defect phase too -- record marking is a property of the
    # framing, not of the address family, so the whole defect matrix applies.
if(NOT WIN32)
    unit_test_rpc2_instance_named(conformance STREAM_SOCKET_UNIX)
endif()

    # Inproc, both ways round: DATAGRAM_INPROC reports RDMA and so exercises
    # the chunk and rdma_msg paths with no hardware and none of TCP_RDMA's
    # emulation in the way, while STREAM_INPROC covers the same models over
    # rpc2's stream framing.  Neither has a descriptor the defect phase could
    # write to, so both self-skip it.
    unit_test_rpc2_instance_named(conformance DATAGRAM_INPROC)
    unit_test_rpc2_instance_named(conformance STREAM_INPROC)

    # Several hundred RPCs per run, plus a raw-socket defect matrix in which a
    # few cases deliberately wait out a reply timeout -- more than the 10s the
    # macro grants by default.
    foreach(proto STREAM_SOCKET_TCP DATAGRAM_TCP_RDMA STREAM_SOCKET_UNIX
            DATAGRAM_INPROC STREAM_INPROC)
        foreach(mech ${EVPL_MECHANISMS})
            if(TEST libevpl/rpc2/conformance_${proto}_${mech})
                set_tests_properties(libevpl/rpc2/conformance_${proto}_${mech}
                                     PROPERTIES TIMEOUT 120)
            endif()
        endforeach()
    endforeach()

    # -----------------------------------------------------------------------
    # The same idea inverted: a hostile server driving libevpl's *client*.
    #
    # conformance.c can only reach the client's outbound path, because the
    # replies it sees come from a real libevpl server and are therefore always
    # well formed.  conformance_client.c is a raw socket pretending to be a
    # server, so the reply bytes are chosen by the test; its model and case
    # table are separate from the server-side ones.
    #
    # It reuses hello_world.x unmodified -- the reply defects live in the RPC
    # envelope and in the framing, so a one-procedure program reaches all of
    # them and keeps the hand-built bytes readable.
    # -----------------------------------------------------------------------

    set(CLIENT_CASES ${QUINT_WORK_DIR}/client_cases.h)

    if(NOT EVPL_CONFORMANCE_CASES_DIR)
    add_custom_command(
        OUTPUT ${CLIENT_CASES}
        COMMAND ${QUINT_SRC_DIR}/generate_client_cases.sh
                ${QUINT_EXECUTABLE} ${PYTHON3_EXECUTABLE}
                ${QUINT_SRC_DIR} ${QUINT_WORK_DIR} ${CLIENT_CASES}
        DEPENDS ${QUINT_SRC_DIR}/client.qnt
                ${QUINT_SRC_DIR}/itf_to_client_cases.py
                ${QUINT_SRC_DIR}/generate_client_cases.sh
        COMMENT "Generating RPC2 client reply cases from the Quint model"
        VERBATIM)
    endif()

    add_custom_target(client_cases DEPENDS ${CLIENT_CASES})

    # krb5_local supplies the acceptor half for the protected reply cases; the
    # _none variant lets the same source compile and self-skip them where
    # kerberos is absent.
    if(KRB5_GSSAPI_FOUND)
        unit_test_rpc2(conformance_client hello_world.x conformance_client.c
                       krb5_local.c)
        target_include_directories(evpl_rpc2_conformance_client PRIVATE
                                   ${KRB5_GSSAPI_INCLUDE_DIRS})
        target_link_directories(evpl_rpc2_conformance_client PRIVATE
                                ${KRB5_GSSAPI_LIBRARY_DIRS})
        target_link_libraries(evpl_rpc2_conformance_client
                              ${KRB5_GSSAPI_LIBRARIES})
    else()
        unit_test_rpc2(conformance_client hello_world.x conformance_client.c
                       krb5_local_none.c)
    endif()
    target_sources(evpl_rpc2_conformance_client PRIVATE ${CLIENT_CASES})
    target_include_directories(evpl_rpc2_conformance_client
                               PRIVATE ${QUINT_WORK_DIR})

    unit_test_rpc2_instance(conformance_client STREAM_SOCKET_TCP 8106)

    # A hundred cases, a handful of which deliberately wait out a reply
    # deadline to prove no callback arrives -- more than the 10s the macro
    # grants by default.
    foreach(mech ${EVPL_MECHANISMS})
        set_tests_properties(
            libevpl/rpc2/conformance_client_STREAM_SOCKET_TCP_${mech}
            PROPERTIES TIMEOUT 120)
    endforeach()

    if(NOT EVPL_CONFORMANCE_CASES_DIR)
    # The models checking themselves: scenario tests plus a random-simulation
    # pass against their invariants.  Separate from generation so that a broken
    # specification is a failing test rather than a failing build.
    add_test(NAME libevpl/rpc2/quint_model
             COMMAND ${QUINT_SRC_DIR}/check_models.sh
                     ${QUINT_EXECUTABLE} ${QUINT_SRC_DIR})
    set_tests_properties(libevpl/rpc2/quint_model PROPERTIES
                         LABELS "quint" TIMEOUT 360)

    # The client model checks itself the same way.  Registered directly rather
    # than through check_models.sh so that the server-side script stays the
    # server-side script -- which is why these two name the backend for
    # themselves: every other quint invocation in this tree goes through a
    # script that does it, so these were the two the fleet-wide pin missed.
    add_test(NAME libevpl/rpc2/quint_client_model
             COMMAND ${QUINT_EXECUTABLE} test --backend=typescript
                     ${QUINT_SRC_DIR}/client.qnt)
    set_tests_properties(libevpl/rpc2/quint_client_model PROPERTIES
                         LABELS "quint" TIMEOUT 360)

    add_test(NAME libevpl/rpc2/quint_client_invariants
             COMMAND ${QUINT_EXECUTABLE} run --backend=typescript
                     ${QUINT_SRC_DIR}/client.qnt
                     --invariant=safety --max-samples=500 --max-steps=50)
    set_tests_properties(libevpl/rpc2/quint_client_invariants PROPERTIES
                         LABELS "quint" TIMEOUT 360)

    endif()
    message(STATUS "RPC2 conformance test enabled (quint: ${QUINT_EXECUTABLE})")
else()
    message(STATUS
        "RPC2 conformance test disabled (supply EVPL_CONFORMANCE_CASES_DIR, or quint and python3 on a Unix host)")
endif()

macro(unit_test_rpc2_instance_spdk test_name protocol port)
    if (HAVE_SPDK)
        set(_test libevpl/rpc2/${test_name}_${protocol}_spdk)

        if(LIBEVPL_NETNS_TESTING)
            add_test(NAME ${_test}
                     COMMAND ${LIBEVPL_SOURCE_DIR}/scripts/netns_test_wrapper.sh
                             ${RPC2_TEST_EXE_${test_name}} -r ${protocol} -p ${port})

            set_tests_properties(${_test} PROPERTIES
                ENVIRONMENT "TEST_FILE=${RPC2_TEST_SRC_${test_name}};EVPL_TEST_CORE_MECH=spdk;ASAN_OPTIONS=detect_leaks=1"
                TIMEOUT 10)
        else()
            add_test(NAME ${_test}
                     COMMAND ${RPC2_TEST_EXE_${test_name}} -r ${protocol} -p ${port})

            set_tests_properties(${_test} PROPERTIES
                RESOURCE_LOCK evpl_net
                ENVIRONMENT "TEST_FILE=${RPC2_TEST_SRC_${test_name}};EVPL_TEST_CORE_MECH=spdk;ASAN_OPTIONS=detect_leaks=1"
                TIMEOUT 10)
        endif()
    endif()
endmacro()
unit_test_rpc2_instance_spdk(multifrag STREAM_SOCKET_TCP 8103)

if(TARGET evpl_rpc2_conformance)
    if(HAVE_TLS)
        foreach(mech ${EVPL_MECHANISMS})
            unit_test_mbt_variant(rpc2 conformance_STREAM_SOCKET_TLS_${mech}
                evpl_rpc2_conformance ${mech} TIMEOUT 180
                ARGS -r STREAM_SOCKET_TLS -p 8104 ENVIRONMENT EVPL_TEST_TLS_MODE=software)
        endforeach()
    endif()
    if(HAVE_RDMACM AND EVPL_RDMA_TEST_IP)
        foreach(mech ${EVPL_MECHANISMS})
            foreach(proto STREAM_RDMACM_RC DATAGRAM_RDMACM_RC)
                unit_test_mbt_variant(rpc2 conformance_${proto}_${mech}
                    evpl_rpc2_conformance ${mech} RDMA TIMEOUT 300
                    ARGS -r ${proto} -p 8104)
            endforeach()
        endforeach()
    endif()
    if(HAVE_LIBFABRIC)
        target_link_libraries(evpl_rpc2_conformance fabric)
        foreach(mech ${EVPL_MECHANISMS})
            foreach(proto STREAM_LIBFABRIC_MSG DATAGRAM_LIBFABRIC_MSG)
                foreach(wait fd pollfd none)
                    unit_test_mbt_variant(rpc2 conformance_libfabric_external_${proto}_${wait}_${mech}
                        evpl_rpc2_conformance ${mech} TIMEOUT 120
                        ARGS -r ${proto} -p 8104 ENVIRONMENT
                        FI_PROVIDER=tcp EVPL_TEST_MBT_FABRIC_WAIT=${wait})
                endforeach()
                unit_test_mbt_variant(rpc2 conformance_${proto}_${mech}
                    evpl_rpc2_conformance ${mech} TIMEOUT 120
                    ARGS -r ${proto} -p 8104 ENVIRONMENT FI_PROVIDER=tcp)
            endforeach()
        endforeach()
    endif()
    if(HAVE_SPDK)
        foreach(mode polling interrupt)
            set(env ASAN_OPTIONS=detect_leaks=1)
            if(mode STREQUAL "interrupt")
                list(APPEND env EVPL_TEST_INTERRUPT=1)
            endif()
            set(protocols STREAM_SOCKET_TCP STREAM_SPDK_TCP)
            if(HAVE_LIBFABRIC)
                list(APPEND protocols STREAM_LIBFABRIC_MSG DATAGRAM_LIBFABRIC_MSG)
            endif()
            if(HAVE_TLS)
                list(APPEND protocols STREAM_SOCKET_TLS)
            endif()
            foreach(proto ${protocols})
                set(proto_env ${env})
                if(proto STREQUAL "STREAM_SOCKET_TLS")
                    list(APPEND proto_env EVPL_TEST_TLS_MODE=software)
                endif()
                unit_test_mbt_variant(rpc2 conformance_${proto}_spdk_${mode}
                    evpl_rpc2_conformance spdk TIMEOUT 120
                    ARGS -r ${proto} -p 8104 ENVIRONMENT ${proto_env} FI_PROVIDER=tcp)
            endforeach()
            foreach(proto STREAM_SOCKET_TCP STREAM_SPDK_TCP)
                unit_test_mbt_variant(rpc2 conformance_client_${proto}_spdk_${mode}
                    evpl_rpc2_conformance_client spdk TIMEOUT 120
                    ARGS -r ${proto} -p 8106 ENVIRONMENT ${env})
            endforeach()
        endforeach()
    endif()
endif()

# C trace replays, distinct from the Quint specification checks (label quint).
get_property(_mbt_tests DIRECTORY PROPERTY TESTS)
foreach(_test ${_mbt_tests})
    if(_test MATCHES "^libevpl/rpc2/conformance")
        set_property(TEST ${_test} APPEND PROPERTY LABELS mbt)
    endif()
endforeach()

if(EVPL_REQUIRE_KRB5_MBT)
    foreach(_test ${_mbt_tests})
        if(_test MATCHES "^libevpl/rpc2/conformance_client_")
            set_property(TEST ${_test} APPEND PROPERTY ENVIRONMENT EVPL_REQUIRE_KRB5_MBT=1)
        endif()
    endforeach()
endif()
