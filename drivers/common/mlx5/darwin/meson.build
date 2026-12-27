# SPDX-License-Identifier: BSD-3-Clause

# The device is reached through the realmlx5 kernel driver, by way of its
# DevX library. The driver's package installs the library and its headers
# in /usr/local, where the compiler finds them. For a copy elsewhere:
#   -Dc_args=-I<directory>/include -Dc_link_args=-L<directory>/lib
if not cc.has_header('realmlx5_devx_shim.h')
    build = false
    reason = 'missing dependency, "realmlx5_devx_shim.h"'
    subdir_done()
endif

devxlib = cc.find_library('realmlx5devx', required: false)
if not devxlib.found()
    build = false
    reason = 'missing dependency, "realmlx5devx"'
    subdir_done()
endif
ext_deps += devxlib

# The steering engine, for flow groups above 0. Without it the driver builds
# and has the port's first table only.
drlib = cc.find_library('realmlx5dr', required: false)
if drlib.found()
    ext_deps += drlib
    cflags += ['-DHAVE_REALMLX5_DR', '-DHAVE_MLX5_DR_CREATE_ACTION_FLOW_METER']
endif
ext_deps += dependency('appleframeworks', modules: ['IOKit', 'CoreFoundation'])

includes += include_directories('.')

sources += files(
        'mlx5_glue.c',
        'mlx5_common_os.c',
)
