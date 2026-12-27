# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2026 Michael David

# The other end of an Ethernet interface of macOS: the HostIf driver extension.
if exec_env != 'darwin'
    build = false
    reason = 'only supported on macOS'
    subdir_done()
endif

ext_deps += dependency('appleframeworks', modules: ['IOKit', 'CoreFoundation'])
# what is said to the extension is defined next to it
includes += include_directories('../../../kernel/darwin/hostif')

sources = files('hostif_ethdev.c')
headers = files('rte_pmd_hostif.h')
require_iova_in_mbuf = false
