# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2026 Michael David

# Thunderbolt networking between Macs, over Apple's Thunderbolt RDMA device.
if exec_env != 'darwin'
    build = false
    reason = 'only supported on macOS'
    subdir_done()
endif

if not cc.has_header_symbol('infiniband/verbs.h', 'IBV_TRANSPORT_THUNDERBOLT')
    build = false
    reason = 'missing dependency, Thunderbolt RDMA in "infiniband/verbs.h" (macOS 26.2 SDK or later)'
    subdir_done()
endif

rdma_lib = cc.find_library('rdma', required: false)
if not rdma_lib.found()
    build = false
    reason = 'missing dependency, "librdma"'
    subdir_done()
endif
# The library is not linked: its verbs are looked up by name when a port is
# opened, so that another verbs library in the program cannot take their place.
# the speed of the cable is read from the I/O registry
ext_deps += dependency('appleframeworks', modules: ['IOKit', 'CoreFoundation'])

sources = files(
        'tbt_ethdev.c',
        'tbt_pipe_loop.c',
        'tbt_pipe_rdma.c',
)
require_iova_in_mbuf = false
