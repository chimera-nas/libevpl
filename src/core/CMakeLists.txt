# SPDX-FileCopyrightText: 2024 - 2025 Ben Jarvis
#
# SPDX-License-Identifier: LGPL-2.1-only

set(CORE_SRC
    evpl.c
    allocator.c
    iovec.c
    iovec_profile.c
    config.c
    protocol.c
    rdma_mr.c
    address.c
    endpoint.c
    bind.c
    logging.c
    memory.c
    doorbell.c
    fd_event.c
    listen.c
    placement.c
    netns.c
    timer.c
    deferral.c
    block.c
    poll.c
    send.c
    recv.c
    rdma.c
    numa.c
)

# Every mechanism supported on this platform is compiled in; the one used is
# chosen at runtime from the global config (see core.c).
set(CORE_SRC ${CORE_SRC} core.c core.h)

if (EVPL_HAVE_EPOLL)
    set(CORE_SRC ${CORE_SRC} epoll.c epoll.h)
endif()

if (EVPL_HAVE_KQUEUE)
    set(CORE_SRC ${CORE_SRC} kqueue.c kqueue.h)
endif()

if (EVPL_HAVE_SELECT)
    set(CORE_SRC ${CORE_SRC} select.c select.h)
endif()

if(EVPL_HAVE_IOCP)
    list(APPEND CORE_SRC iocp.c iocp.h)
endif()
set(BACKEND_LIBDEPS)

set(CORE_SRC ${CORE_SRC} socket/tcp_rdma.c socket/tcp_rdma.h)

if(WIN32)
    list(APPEND CORE_SRC winsock/winsock.c)
    add_subdirectory(winsock)
else()
set(CORE_SRC ${CORE_SRC} socket/tcp.c socket/tcp.h socket/common.h socket/udp.c socket/udp.h socket/unix_stream.c socket/unix_stream.h)
add_subdirectory(socket)
endif()

# Thread-to-thread transport.  No kernel facility, so unconditional.
set(CORE_SRC ${CORE_SRC} inproc/inproc.c inproc/inproc.h)
add_subdirectory(inproc)

# Block I/O over plain pread()/pwrite() on a per-device service thread.  Needs
# no kernel async facility either, so it is the block backend that exists
# everywhere -- notably macOS, which has nothing io_uring/libaio-shaped.
set(CORE_SRC ${CORE_SRC} pread/pread_block.c pread/pread.h)
add_subdirectory(pread)

# Both crypto backends share transport and asynchronous buffer ownership.
if (HAVE_TLS)
    if(WIN32)
        list(APPEND CORE_SRC tls/schannel.c tls/schannel_credentials.c tls/stream_tls.c)
    else()
        list(APPEND CORE_SRC tls/openssl.c)
        if(EVPL_TLS_MEMORY_BIO)
            list(APPEND CORE_SRC tls/stream_tls.c tls/stream_openssl.c)
        else()
            list(APPEND CORE_SRC tls/tls.c)
        endif()
    endif()
    add_subdirectory(tls)
endif()

if (HAVE_VFIO)
    set(CORE_SRC ${CORE_SRC} vfio/vfio.c vfio/vfio.h vfio/nvme.h)
    add_subdirectory(vfio)
endif()

if (HAVE_IO_URING)
    set(CORE_SRC ${CORE_SRC} io_uring/io_uring.c io_uring/io_uring_tcp.c io_uring/io_uring_block.c io_uring/io_uring.h)
    if (HAVE_IO_URING_NVME)
        set(CORE_SRC ${CORE_SRC} io_uring/io_uring_nvme_block.c)
    endif()
    add_subdirectory(io_uring)
    # Link the liburing that configuration found rather than whatever -luring
    # resolves to at link time: a toolchain with a distro liburing and a newer
    # one under /usr/local (the devcontainer) would otherwise take the feature
    # tests from one and the library from the other, and io_uring_register_ifq
    # ends up undefined.
    set(BACKEND_LIBDEPS ${BACKEND_LIBDEPS} ${URING_LIB})
endif()

if (HAVE_LIBAIO)
    set(CORE_SRC ${CORE_SRC} libaio/libaio.c libaio/libaio_block.c libaio/libaio.h)
    add_subdirectory(libaio)
    set(BACKEND_LIBDEPS ${BACKEND_LIBDEPS} aio)
endif()

if (HAVE_RDMACM)
    set(CORE_SRC ${CORE_SRC} rdmacm/rdmacm.c rdmacm/rdmacm.h)
    add_subdirectory(rdmacm)
    set(BACKEND_LIBDEPS ${BACKEND_LIBDEPS} ${RDMACM_LIB} ${IBVERBS_LIB})
endif()

if (HAVE_LIBFABRIC)
    set(CORE_SRC ${CORE_SRC} libfabric/libfabric.c libfabric/libfabric.h)
    add_subdirectory(libfabric)
    set(BACKEND_LIBDEPS ${BACKEND_LIBDEPS} fabric)
endif()

if (HAVE_XLIO)
    set(CORE_SRC ${CORE_SRC} xlio/xlio.c xlio/xlio.h xlio/tcp.c xlio/common.h)
    add_subdirectory(xlio)
endif()

if (HAVE_SPDK)
    set(CORE_SRC ${CORE_SRC}
        spdk/spdk_core.c spdk/evpl_spdk.h
        spdk/spdk_framework.c
        spdk/spdk_managed.c spdk/spdk_managed.h
        spdk/spdk_sock_common.h
        spdk/spdk_block.c
        spdk/tcp.c
        thread/thread_spdk.c)
    add_subdirectory(spdk)
    set(BACKEND_LIBDEPS ${BACKEND_LIBDEPS} ${SPDK_LINK_TARGETS})
endif()

set(CORE_SRC ${CORE_SRC} thread/thread.c)
add_subdirectory(thread)

add_library(evpl SHARED ${CORE_SRC})
target_compile_definitions(evpl PRIVATE EVPL_BUILD)
if(MSVC)
    target_compile_options(evpl PUBLIC $<$<COMPILE_LANGUAGE:C>:/experimental:c11atomics>)
    target_compile_definitions(evpl PUBLIC $<$<CONFIG:Debug>:EVPL_IOVEC_TRACE=1>)
    target_compile_definitions(evpl PRIVATE $<$<CONFIG:Debug>:EVPL_ASSERT=1>)
endif()

# Both options change the public iovec layout or inline reference handling.
# Consumers outside this directory must use the same representation as evpl.
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    target_compile_definitions(evpl PUBLIC EVPL_IOVEC_TRACE=1)
endif()
if(EVPL_IOVEC_PROFILE)
    target_compile_definitions(evpl PUBLIC EVPL_IOVEC_PROFILE=1)
endif()

# Base dependencies present on every platform.
set(EVPL_LIBDEPS ${BACKEND_LIBDEPS} prometheus-c)

# libnuma is Linux-only; on macOS numa.c compiles to a stub with no link dep.
if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(EVPL_LIBDEPS ${EVPL_LIBDEPS} numa)
endif()

# OpenSSL is only needed when TLS is compiled in.  Use the imported targets so
# the include and library paths of a non-standard prefix (Homebrew's keg-only
# openssl@3) come along automatically.
if (HAVE_TLS AND NOT WIN32)
    set(EVPL_LIBDEPS ${EVPL_LIBDEPS} OpenSSL::SSL OpenSSL::Crypto)
endif()

if(WIN32)
    list(APPEND EVPL_LIBDEPS ws2_32 secur32 crypt32 ncrypt bcrypt)
endif()
target_link_libraries(evpl ${EVPL_LIBDEPS})

install(TARGETS evpl RUNTIME DESTINATION bin LIBRARY DESTINATION lib ARCHIVE DESTINATION lib)

if (NOT DISABLE_TESTS)
    add_subdirectory(tests)
endif()
