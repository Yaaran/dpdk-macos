..  SPDX-License-Identifier: BSD-3-Clause

HostIf Poll Mode Driver
=======================

The ``net_hostif`` virtual device connects a DPDK primary process
to an Ethernet interface on macOS.
Packets transmitted by macOS arrive on the DPDK Rx queue.
Packets sent on the DPDK Tx queue arrive in the macOS network stack.
The HostIf DriverKit extension and the PMD exchange frames through two shared rings.

The PMD can run on its own.
To share a physical card, ``dpdk-hostif`` forwards packets between the virtual device
and a card owned by DPDK.
Only the worker opens ``net_hostif``.
Other applications can join the worker as secondary processes
and use separate queues on the card.


Build and deployment
--------------------

Build the PMD on macOS with IOKit and CoreFoundation.
For example, to include the sharing applications and the :doc:`igc` driver
on Apple Silicon, run the following from the DPDK source directory::

   meson setup build-hostif -Ddefault_library=static \
       -Denable_drivers=bus/pci,bus/vdev,mempool/ring,net/hostif,net/intel/e1000 \
       -Denable_apps=hostd,hostif,hostif-app -Dtests=false
   ninja -C build-hostif app/dpdk-hostd app/dpdk-hostif app/dpdk-hostif-app

The extension requires Xcode's DriverKit SDK and is built separately.
Use a dedicated local output directory outside any file synchronization service.
Finder metadata added by a file provider can invalidate bundle signatures.
For example::

   out=$(mktemp -d)
   DRIVERKIT_BUILD="$out" DPDK_BUILD="$PWD/build-hostif" kernel/darwin/hostif/build.sh

The script creates an ad hoc signed ``DPDKHost.app`` under ``$out``.
It includes ``dpdk-hostd`` and ``dpdk-hostif`` if present in ``$DPDK_BUILD/app``.
Building the bundle does not install or activate it.
Starting a port requires a compatible extension approved and active on the Mac.
Keep the PMD and extension on the same version of ``kernel/darwin/hostif/hostif_abi.h``.

Sharing a PCI card also requires PCIPass.
Review ``kernel/darwin/pcipass/README.md`` and the device list before deployment.
PCIPass claims every matching device, which can interrupt existing connections.
Keep a separate management interface available.


Virtual device arguments
------------------------

For a standalone port, pass a virtual device argument such as
``--vdev=net_hostif0,mac=02:00:00:00:01:01``.
Use ``--no-pci`` when no PCI device is needed.

``mac=<address>``
   Set the interface's unicast MAC address.
   The extension allows one active client per address.
   Without this option the PMD copies the followed port's MAC at start
   or generates a random address for a standalone port.

``follow=<port name>``
   Report another ethdev's link to macOS.
   The named port must exist when HostIf starts.
   Poll the HostIf port with ``rte_eth_link_get_nowait()`` to propagate changes.
   If the other port disappears, HostIf reports link down.
   Without this option the started port reports a fixed full-duplex 1 Gbit/s link.
   The application is responsible for forwarding packets between the ports.

The ``rte_pmd_hostif_wanted()`` function in ``rte_pmd_hostif.h``
reports a new macOS media selection to the application.
It returns 1 with the requested speed in Mbit/s (0 for autonegotiation)
and duplex setting, 0 for no change, or a negative error code.
The sharing worker applies these requests to the card.


Queue ownership
---------------

The worker reserves queue 0 of the physical port for macOS.
Each ``--app-mac`` assigns the next Rx and Tx queue pair, starting at 1.
Addresses must be distinct unicast addresses and differ from the host address.
The worker accepts up to 15 application addresses, subject to the card's queue limits.
The default host MAC is the card's address; ``--host-mac`` overrides it.
Use ``--port`` to select a port by name when more than one is available.

For each assigned destination MAC, the worker first tries an ingress flow rule.
If the card cannot steer that address, the worker receives the frames on queue 0
and enqueues them on a single-producer, single-consumer ring named ``hostif_rx_N``,
where ``N`` is the assigned queue number.
The worker may enable promiscuous mode on the card if adding the MAC filter fails.
Broadcast, multicast and other unassigned traffic stays with macOS.

Use the same DPDK build, driver order, runtime directory and file prefix in both processes.
Choose separate lcores and give each application exclusive use of its assignment.
A secondary should look up the ``hostif`` mbuf pool and its ``hostif_rx_N`` ring.
For a hardware-steered assignment, receive directly from Rx queue ``N``.
For a software-steered assignment, dequeue from the ring.
Both paths transmit on physical Tx queue ``N``.
Free received mbufs and any mbufs rejected by the Tx burst.
Leave port configuration, flow rules and device lifetime to the primary.
Stop the secondary if the worker exits and check the assignment again before reattaching.

The example secondary ``dpdk-hostif-app`` expects the card to be the first port.
It takes ``--proc-type=secondary`` and the worker's ``--file-prefix`` as EAL arguments.
After ``--``, specify ``--queue``, ``--mac``, ``--ask`` (a peer IPv4 address)
and ``--count`` to send a bounded series of ARP requests.


Supervisor
----------

``dpdk-hostd`` monitors PCIPass cards and manages workers by PCI address.
The system service reads ``/Library/Preferences/org.dpdkhost.plist``.
Read ``/var/run/dpdk-host/status.json`` or run ``DPDKHost status``
to check the running worker, lcore, file prefix and ordered application MACs.

``share``
   Run a worker with shared memory for secondary processes. This is the default.

``macos``
   Run a worker with ``--no-shconf`` for macOS alone.

``passthrough``
   Leave the card available to an independent DPDK primary.

``disabled``
   Hold the card without running a worker.

Changing the effective mode, lcore or ordered queue list can restart the worker
and interrupt the macOS interface. Stop secondaries before making such changes.
After unplug or re-enumeration, verify the current PCI address and running state.
An unplugged entry can retain an old assignment.


System sleep
------------

A PCI card loses its power when macOS sleeps.
Accessing a register of a card without power stops the whole system,
so nothing may use the card's registers from then on.

``dpdk-hostd`` stops its workers when macOS announces the sleep
and lets the system sleep once they have ended.
The macOS interface is down in the meantime, and its status is ``asleep``.
After the wake the supervisor starts the workers again.
Secondary processes must be started again as well.

Any other DPDK process using a PCIPass card is covered by the PCI bus driver.
Before the system sleeps, the bus replaces the card's registers in the process
with memory reading all ones and reports ``RTE_DEV_EVENT_REMOVE`` for the device,
as it does when the card is unplugged.
A thread still polling the port comes to no harm, but the port no longer works.
The application must stop using the port when it receives the event.
After the wake it can end and be started again,
or remove the port and probe the device again.

A process that maps a PCIPass card without the DPDK PCI bus driver
has to do the same itself: see ``kernel/darwin/pcipass/README.md``.


Limitations and statistics
--------------------------

The virtual port has one Rx and one Tx queue.
Each ring contains 1,024 slots holding up to 2,040 bytes per frame, excluding FCS.
The maximum MTU is 2,022 bytes, reserving space for Ethernet and one VLAN tag.
Rx requires a single mbuf with room for the MTU and both headers after headroom.
Tx accepts segmented packets and pads short frames to 60 bytes.
Promiscuous and all-multicast requests on the virtual port have no effect.

The PMD reports per-queue packet and byte counts through ethdev.
``imissed`` counts frames dropped by the extension on the way from macOS.
Resetting the PMD statistics changes the local baseline
and leaves the extension's counters intact.
