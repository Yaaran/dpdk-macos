# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2017 Intel Corporation

deps += ['pci']
headers = files('rte_bus_pci.h')
driver_sdk_headers = files('bus_pci_driver.h')
sources = files('pci_common.c',
    'pci_params.c')
if is_linux
    sources += files(
            'pci_common_uio.c',
            'linux/pci.c',
            'linux/pci_uio.c',
            'linux/pci_vfio.c',
    )
    includes += include_directories('linux')
endif
if is_freebsd
    sources += files(
            'pci_common_uio.c',
            'bsd/pci.c',
    )
    includes += include_directories('bsd')
endif
if exec_env == 'darwin'
    sources += files('darwin/pci.c')
    headers += files('darwin/rte_pci_darwin.h')
    includes += include_directories('darwin')
    # the interface of the PCIPass driver extension, kept with the extension
    includes += include_directories('../../../kernel/darwin/pcipass')
    ext_deps += dependency('appleframeworks', modules: ['IOKit', 'CoreFoundation'])
endif
if is_windows
    sources += files(
            'windows/pci.c',
            'windows/pci_netuio.c',
    )
    includes += include_directories('windows')
endif

require_iova_in_mbuf = false

deps += ['kvargs']
