# SPDX-License-Identifier: BSD-3-Clause
# Copyright 2020 Mellanox Technologies, Ltd

includes += include_directories('.')

# The steering engine, as in common/mlx5: flow groups above 0.
if cc.find_library('realmlx5dr', required: false).found()
    cflags += ['-DHAVE_REALMLX5_DR', '-DHAVE_MLX5_DR_CREATE_ACTION_FLOW_METER']
endif
sources += files(
        'mlx5_os.c',
        'mlx5_mp_os.c',
        'mlx5_ethdev_os.c',
        'mlx5_vlan_os.c',
        'mlx5_flow_os.c',
        'mlx5_lsc_intr.c',
)
