#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2020 Intel Corporation

# Script to fix flags for static linking in pkgconfig files from meson
# Should be called from meson build itself
import os
import sys


def fix_libs_private(line):
    if not line.startswith("Libs.private"):
        return line
    libdir = "${libdir}"
    ldflags = []
    for flag in line.split():
        # Meson's uninstalled file has separate paths for drivers and libraries.
        if flag.startswith("-L${prefix}/"):
            libdir = flag[2:]
        if flag.startswith("-lrte_"):
            archive = "lib" + flag[2:] + ".a"
            if is_darwin:
                flag = f"-Wl,-force_load,{libdir}/{archive}"
            else:
                flag = "-l:" + archive
        ldflags.append(flag)
    return " ".join(ldflags) + "\n"


def process_pc_file(filepath):
    print("Processing", filepath)
    with open(filepath) as src:
        lines = src.readlines()
    with open(filepath, "w") as dst:
        dst.writelines([fix_libs_private(line) for line in lines])


if "MESON_BUILD_ROOT" not in os.environ or len(sys.argv) != 2:
    print("This script must be called from a meson build environment")
    sys.exit(1)
is_darwin = sys.argv[1] == "darwin"
for root, dirs, files in os.walk(os.environ["MESON_BUILD_ROOT"]):
    for f in files:
        if f in ("libdpdk.pc", "libdpdk-uninstalled.pc"):
            process_pc_file(os.path.join(root, f))
