# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2026 Michael David

if not is_darwin
    build = false
    reason = 'only supported on macOS'
    subdir_done()
endif

sources = files('main.c')
deps += ['ethdev']
