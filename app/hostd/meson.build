# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2026 Michael David

if not is_darwin
    build = false
    reason = 'only supported on macOS'
    subdir_done()
endif
if not dpdk_conf.has('RTE_NET_HOSTIF')
    build = false
    reason = 'missing driver, "net/hostif"'
    subdir_done()
endif

sources = files('main.c')
deps += ['net', 'pci']
# names devices as the PCI bus does
includes += include_directories('../../drivers/bus/pci/darwin', '../../kernel/darwin/pcipass')
ext_deps += dependency('appleframeworks', modules: ['IOKit', 'CoreFoundation'])
