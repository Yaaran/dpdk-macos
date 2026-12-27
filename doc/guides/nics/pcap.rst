.. SPDX-License-Identifier: BSD-3-Clause
   Copyright(c) 2010-2015 Intel Corporation.

Pcap Poll Mode Driver
=====================

The pcap-based PMD (**librte_net_pcap**) reads and writes packets using the pcap library,
both from files on disk and from physical NIC devices using standard kernel drivers.

For more information about the pcap library, see the
`libpcap documentation <https://www.tcpdump.org/manpages/pcap.3pcap.html>`_.

.. note::

   The pcap-based PMD requires the libpcap development files to be installed.
   This applies to Linux, FreeBSD, macOS and Windows.
   On macOS the SDK supplies the headers and the system provides libpcap.
   File streams need no interface privileges.
   Live streams require access to the BPF devices and an Ethernet interface.
   The macOS loopback interface (``lo0``) uses ``DLT_NULL`` and cannot be used.


Using the Driver from the EAL Command Line
------------------------------------------

DPDK allows pseudo-Ethernet devices, as the pcap driver,
to be created at application startup time during EAL initialization.

To do so, pass the ``--vdev=net_pcap0`` parameter to the EAL.
This parameter accepts options to allocate and use pcap-based Ethernet
transparently by the application.
This can be used, for example, for testing on a virtual machine
where there are no Ethernet ports.

The device name must start with the ``net_pcap`` prefix followed by numbers or letters.
The name must be unique for each device.
Each device can have multiple stream options and multiple devices can be used.
Multiple device definitions can be specified using multiple ``--vdev`` arguments.
Device name and stream options must be separated by commas as shown below:

.. code-block:: console

   dpdk-testpmd -l 0-3 \
      --vdev 'net_pcap0,stream_opt0=..,stream_opt1=..' \
      --vdev='net_pcap1,stream_opt0=..'

Device Streams
~~~~~~~~~~~~~~

Use either one bidirectional ``iface`` stream or separate Rx and Tx streams.
With separate streams, each direction can use files or interfaces, including
both ``rx_iface`` and ``rx_iface_in`` on different receive queues.
For example, a device can read from an interface and write to a file.
Mixing files and interfaces in the same direction is unsupported.

The stream types are:

``rx_pcap``

   Defines a reception stream based on a pcap file.
   The driver reads each packet within the given pcap file
   as if it was receiving it from the wire.
   The value is a path to a valid pcap file::

      rx_pcap=/path/to/file.pcap

``tx_pcap``

   Defines a transmission stream based on a pcap file.
   The driver writes each received packet to the given pcap file.
   The file is overwritten if it already exists and it is created if it does not.
   The value is a path to a pcap file::

      tx_pcap=/path/to/file.pcap

   The driver flushes the file header at open and the packet records after
   each burst. If a write fails, the driver consumes the affected burst and
   counts its packets in ``oerrors``. Some records may be incomplete.
   Subsequent bursts on that queue count as errors until the port restarts.
   Restarting the port overwrites the output file.

``rx_iface``

   Defines a reception stream based on a network interface name.
   The driver reads packets from the given interface
   using the kernel driver for that interface.
   The driver captures both the incoming and outgoing packets on that interface.
   The value is an interface name::

      rx_iface=eth0

``rx_iface_in``

   Defines a reception stream based on a network interface name.
   The driver reads packets from the given interface
   using the kernel driver for that interface.
   The driver captures only the incoming packets on that interface.
   If libpcap cannot select this direction, device probe or restart fails.
   The value is an interface name::

      rx_iface_in=eth0

``tx_iface``

   Defines a transmission stream based on a network interface name.
   The driver sends packets to the given interface
   using the kernel driver for that interface.
   The value is an interface name::

      tx_iface=eth0

``iface``

   Defines a device mapping a network interface.
   The driver both reads and writes packets from and to the given interface.
   The value is an interface name::

      iface=eth0

Multi-queue Support
~~~~~~~~~~~~~~~~~~~

The pcap PMD supports up to 16 receive and 16 transmit queues per device.
The number of receive queues is determined
by the number of ``rx_pcap`` or ``rx_iface`` and ``rx_iface_in`` arguments provided.
Similarly, the number of transmit queues is determined
by the number of ``tx_pcap`` or ``tx_iface`` arguments.

Each input queue opens its own handle and reads the entire input file.
Use a distinct output file for each transmit queue.

Multi-process Support
~~~~~~~~~~~~~~~~~~~~~

Configure and start the port in the primary before attaching secondaries.
Assign each queue to a single process for the lifetime of the port.
Close secondary ports before stopping or reconfiguring the primary port.
Closing a secondary releases its local handles and leaves the port running.

Each process opens its own capture handles using the primary's stream names.
Use absolute file paths or the same working directory in all processes.
Only regular files can be reopened; standard streams and named pipes cannot.
Normal file readers start at the beginning; ``infinite_rx`` uses the shared
replay ring populated by the primary.
With ``eof``, the process reading the last queue signals the link change.
Packet and byte counters are shared, while ``imissed`` reports kernel drops
on the calling process's capture handles.

For ``tx_pcap``, the primary creates or overwrites the file.
Secondaries open existing regular files in append mode and preserve earlier records.
Attaching to a port with a file output requires ``pcap_dump_open_append()``
in libpcap, and the file header must match the configured capture format.

Runtime Config Options
~~~~~~~~~~~~~~~~~~~~~~

* Use pcap interface physical MAC

  When the ``iface=`` configuration is set,
  the selected interface's physical MAC address can be used.
  This can be done with the ``phy_mac`` devarg, for example::

     --vdev 'net_pcap0,iface=eth0,phy_mac=1'

* Use the Rx pcap file to infinitely receive packets

  When the ``rx_pcap=`` configuration is set,
  the selected pcap file can be used for basic performance testing.
  This can be done with the ``infinite_rx`` devarg, for example::

     --vdev 'net_pcap0,rx_pcap=file_rx.pcap,infinite_rx=1'

  When this mode is used, it is recommended to drop all packets on transmit
  by not providing a ``tx_pcap`` or ``tx_iface``.

  This option is device-wide,
  so all queues on a device will either have this enabled or disabled.
  This option should only be provided once per device.
  Queue setup preloads each nonempty input file into its own ring.
  The pool must have enough space for those packets and for receive bursts.
  Reconfiguring a queue reloads its file from the beginning.

* Signal end-of-file via link status change

  In case ``rx_pcap=`` configuration is set, the user may want to be notified
  when all packets in the pcap file have been read.
  This can be done with the ``eof`` devarg, for example::

     --vdev 'net_pcap0,rx_pcap=file_rx.pcap,eof=1'

  When enabled, the driver sets link down and generates one LSC event
  after every configured receive queue has reached end of file.
  This includes queues with deferred start.
  Input streams beyond the configured queue count do not delay the event.
  If the device is stopped and restarted, the EOF state is reset.
  This option cannot be combined with ``infinite_rx``.

* Drop all packets on transmit

  To drop all packets on transmit for a device,
  do not provide a ``tx_pcap`` or ``tx_iface``, for example::

     --vdev 'net_pcap0,rx_pcap=file_rx.pcap'

  In this case, one Tx drop queue is created for each Rx queue on that device.

* Receive no packets on Rx

  To run without receiving any packets on Rx,
  do not provide a ``rx_pcap`` or ``rx_iface``, for example::

     --vdev 'net_pcap0,tx_pcap=file_tx.pcap'

  In this case, one dummy Rx queue is created for each Tx queue argument passed.

* Set the snapshot length for packet capture

  The snapshot length controls the maximum number of bytes captured per packet.
  This affects both interface capture and pcap file output.
  The default value is 65535 bytes,
  which captures complete packets up to the maximum Ethernet jumbo frame size.
  Reducing this value can improve performance when only packet headers are needed.

  The driver processes ``snaplen`` before opening the interface or output file,
  regardless of its position in the argument list.
  Example::

     --vdev 'net_pcap0,snaplen=1518,iface=eth0'
     --vdev 'net_pcap0,snaplen=9000,rx_pcap=in.pcap,tx_pcap=out.pcap'

  The reported ``max_rx_pktlen`` includes a four-byte Ethernet FCS
  and is at least the minimum Ethernet frame length of 64 bytes.
  For example, ``snaplen=1514`` reports ``max_rx_pktlen=1518`` and ``max_mtu=1500``.
  The reported MTU is capped at 65535 bytes.
  These limits do not add bytes to a capture or change the requested snapshot length.

Receive Buffer Sizing
~~~~~~~~~~~~~~~~~~~~~

Without ``RTE_ETH_RX_OFFLOAD_SCATTER``, an input queue needs room after mbuf
headroom for the configured MTU, Ethernet header and one outer VLAN tag.
At MTU 1500 this requires 1518 bytes, even with VLAN stripping enabled.
The driver copies the packet before removing the tag.
Allow the same space in ``snaplen`` to capture a full tagged frame.

Enable scatter to receive a packet across several mbufs.
``infinite_rx`` requires single-segment packets and enough room for
the largest record in the file.

Testing the Driver
~~~~~~~~~~~~~~~~~~

The ``pcap_pmd_autotest`` interface tests transmit packets.
By default, they use an Ethernet loopback interface or a dedicated
``dummy0`` or ``disc0`` test interface and skip if none is available.
To select a specific Ethernet test interface, set ``DPDK_TEST_PCAP_IFACE``
in the environment of ``dpdk-test``.
If the selected interface is unavailable, the tests skip without trying another one.
Only the link change test brings an interface down and up,
and only on ``dummy0`` or ``disc0`` when the link is initially up.

The file-only ``pcap_mp_autotest`` starts a secondary process to check
capture preservation, replay, timestamps, statistics and port state on detach.
With older libpcap versions that lack ``pcap_dump_open_append()``,
it checks that the secondary can replay packets while ports with file output
remain available only to the primary.
Run it with shared EAL memory and no other ports, for example::

   dpdk-test -l 0 --no-pci --no-telemetry -m 64 -- pcap_mp_autotest

Examples of Usage
~~~~~~~~~~~~~~~~~

Read packets from one pcap file and write them to another:

.. code-block:: console

   dpdk-testpmd -l 0-3 \
      --vdev 'net_pcap0,rx_pcap=file_rx.pcap,tx_pcap=file_tx.pcap' \
      -- --port-topology=chained

Read packets from a network interface and write them to a pcap file:

.. code-block:: console

   dpdk-testpmd -l 0-3 \
      --vdev 'net_pcap0,rx_iface=eth0,tx_pcap=file_tx.pcap' \
      -- --port-topology=chained

Read packets from a pcap file and write them to a network interface:

.. code-block:: console

   dpdk-testpmd -l 0-3 \
      --vdev 'net_pcap0,rx_pcap=file_rx.pcap,tx_iface=eth1' \
      -- --port-topology=chained

Forward packets through 2 network interfaces:

.. code-block:: console

   dpdk-testpmd -l 0-3 \
      --vdev 'net_pcap0,iface=eth0' --vdev='net_pcap1,iface=eth1'

Enable 2 Tx queues on a network interface:

.. code-block:: console

   dpdk-testpmd -l 0-3 \
      --vdev 'net_pcap0,rx_iface=eth1,tx_iface=eth1,tx_iface=eth1' \
      -- --txq 2

Read only incoming packets from a network interface
and write them back to the same network interface:

.. code-block:: console

   dpdk-testpmd -l 0-3 \
      --vdev 'net_pcap0,rx_iface_in=eth1,tx_iface=eth1'

Using Pcap-based PMD with the testpmd Application
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

One of the first things that testpmd does before starting to forward packets
is to flush the Rx streams by reading the first 512 packets on every Rx stream
and discarding them.
When using a pcap-based PMD, this behavior can be turned off
using the ``--no-flush-rx`` option:

.. code-block:: console

   --no-flush-rx

This option is also available in the runtime command line:

.. code-block:: console

   set flush_rx on/off

It is useful for the case where the ``rx_pcap`` is being used
and no packets are meant to be discarded.
Otherwise, the first 512 packets from the input pcap file
will be discarded by the Rx flushing operation.

.. code-block:: console

   dpdk-testpmd -l 0-3 \
      --vdev 'net_pcap0,rx_pcap=file_rx.pcap,tx_pcap=file_tx.pcap' \
      -- --port-topology=chained --no-flush-rx

.. note::

   The network interface provided to the PMD should be up.
   The PMD will return an error if the interface is down,
   and the PMD itself won't change the status of the external network interface.

Features and Limitations
~~~~~~~~~~~~~~~~~~~~~~~~

* Setting ``rx_deferred_start`` or ``tx_deferred_start`` leaves that queue stopped
  when the port starts. Use the ethdev queue start and information functions
  to start it and check its state. Capture handles still open at probe time.

* When ``RTE_ETH_RX_OFFLOAD_VLAN_STRIP`` is enabled,
  the driver removes the outer 802.1Q tag via ``rte_vlan_strip()``
  if the capture includes the complete tagged Ethernet header.
  Both ordinary and infinite Rx count bytes before stripping.
  The strip setting can be changed at runtime through ``vlan_offload_set``.

* The PMD will transparently insert a VLAN tag to transmitted packets
  if the mbuf has ``RTE_MBUF_F_TX_VLAN`` set.
  For an indirect mbuf, the driver copies the packet using the direct
  buffer's pool so that the original packet remains unchanged.

* With ``RTE_ETH_RX_OFFLOAD_TIMESTAMP`` enabled, Rx timestamps are in nanoseconds.
  When a live capture backend only supports microsecond precision,
  the driver converts its timestamps to nanoseconds.

* In ``iface`` mode, the PMD supports link status change (LSC) notifications.
  When the application enables ``intr_conf.lsc`` in the port configuration,
  the driver polls the underlying network interface once per second
  and generates a ``RTE_ETH_EVENT_INTR_LSC`` callback when the link state changes.
