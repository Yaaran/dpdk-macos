#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Michael David
# install.sh on|off : install or remove the PCIPass driver.
# While installed, it takes the devices in devices.conf away from macOS.
cd "$(dirname "$0")" || exit 1
app=${DRIVERKIT_BUILD:-build}/PCIPass.app/Contents/MacOS/PCIPass
case "$1" in
on)  sudo systemextensionsctl developer on || exit 1
     "$app" activate || exit 1 ;;
off) "$app" deactivate || exit 1 ;;
*)   echo "usage: $0 on|off" >&2; exit 2 ;;
esac
systemextensionsctl list
