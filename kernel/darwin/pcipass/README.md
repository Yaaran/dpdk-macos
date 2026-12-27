# PCIPass: PCI passthrough for DPDK on macOS

A DriverKit driver extension that takes a PCI device from macOS and hands it
to one user-space process, as vfio-pci does on Linux and nic_uio on FreeBSD.
The PCI bus driver (`drivers/bus/pci/darwin`) is its client; `pcipass_abi.h`
is the interface between the two.

- `devices.conf`: the devices the extension takes (vendor:device).
- `dext/`: the extension. `app/`: the application that installs it.
- `client/pcipass-test.c`: a test client that needs no DPDK.
- `./build.sh`: builds all three into `build/` (needs Xcode's DriverKit SDK;
  the meson build does not build this directory). For a synced checkout,
  set `DRIVERKIT_BUILD` to a dedicated local directory outside the sync
  service. A file provider can add Finder metadata that invalidates the
  signature. Use the same setting for `install.sh`. Relative output paths
  are resolved from `kernel/darwin/pcipass`.
- `./install.sh on|off`: installs or removes the extension. The application
  must be in /Applications, and with ad-hoc signing the machine must have
  System Integrity Protection off and system-extension developer mode on.

## Secondary processes

One process owns the device. From version 0.7 on, while it does, other
processes can open the extension with `PCIPASS_OPEN_SECONDARY` as the type
given to `IOServiceOpen()`. They can map the registers and use the calls that
read; memory for the device, the interrupt, resets and configuration writes
are refused them (`kIOReturnNotPermitted`). DPDK does this for a secondary
process (`dpdk-proc-info`, `dpdk-pdump`, ...): it maps the registers at the
addresses the primary has them.

A secondary process can write the device's registers, as on Linux. It is as
able as the primary to tell the device an address the device cannot reach.

`pcipass-test igc second`, run while another process has the device, shows
what a secondary process is allowed.

## System sleep and unplug

A device loses its power when the system sleeps. A process that reads or
writes a register of a device without power stops the whole system (a bus
error taken as a kernel panic), and the extension cannot take the registers
out of a process that has mapped them: ending its connection leaves them
mapped until the process closes it.

So a process looks after itself. The PCI bus driver of DPDK does it for a
DPDK application: at `kIOMessageSystemWillSleep`, and when the extension's
service is terminated by an unplug, it maps memory reading all ones over the
registers (`mmap()` with `MAP_FIXED`), tells the application with
`RTE_DEV_EVENT_REMOVE`, and only then lets the system sleep. Closing the
connection unmaps what the system had put at those addresses, so it maps the
memory again afterwards, and a fault handler does the same for a thread that
gets there first.

From version 0.9 on, the extension ends every connection when its power is
about to go, waits up to three seconds for them to stop, and refuses opens
and calls (`kIOReturnOffline`) until the power is back. `PCIPASS_REVOKE`
ends every connection on request. The process that had the device opens it
again after the wake and starts with a reset, as always.

`pcipass-test x gone` and `pcipass-test x gone revoke` show both halves on
a device that keeps its power.
