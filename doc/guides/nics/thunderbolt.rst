..  SPDX-License-Identifier: BSD-3-Clause
    Copyright(c) 2026 Michael David

Thunderbolt Poll Mode Driver
============================

The Thunderbolt poll mode driver (``net_thunderbolt``) carries Ethernet packets
over a Thunderbolt 5 cable between two Macs.
It works in user space on Apple's Thunderbolt RDMA device
and needs no kernel extension.

Both ends of the cable must run this driver.
It does not talk to the Thunderbolt IP interface (``enN``) of the other Mac.
That interface keeps working next to the driver on both Macs.


Requirements
------------

* macOS 26.2 or later, on both Macs, and a Thunderbolt 5 cable between them.
* Thunderbolt RDMA enabled on both Macs:
  ``rdma_ctl enable``, run once in Recovery.
* An RDMA device for the port in use.
  ``ibv_devices`` lists them as ``rdma_enN``,
  where ``enN`` is the Thunderbolt interface of the same port.

The process needs no special rights.
The driver uses no IP address of the Thunderbolt interface.


Usage
-----

The driver takes a port only when asked to, by name::

   dpdk-testpmd -l 0-2 --no-pci --vdev net_thunderbolt0,dev=rdma_en6 -- -i

It lets go of the port when the port is closed or the process ends.
Other Thunderbolt ports are not touched.

Device arguments:

``dev`` (mandatory)
  Name of the RDMA device, ``rdma_enN``. ``enN`` is accepted as well.

``peer_timeout_ms`` (default 2000)
  How long the peer may be silent, or take no packets,
  before the link is reported down.
  0 switches the check off.

``pack`` (default 1)
  Put several small packets into one frame. See `Packing`_.
  0 switches it off for what this end sends.

``zero_copy`` (default 1)
  Send from, and receive into, mbuf memory where that is possible.
  See `Zero copy`_. 0 makes the driver copy every packet.

``bye`` (default 1)
  Tell the peer when the port stops.
  0 makes a stop look like a process that was killed; for tests.


How it works
------------

The RDMA device moves messages of up to 4096 bytes, one cable frame each,
between user-space queues of the two Macs, without a system call per message.
The driver uses it as a pipe for frames and adds a 4-byte header to each.

Sessions
~~~~~~~~

The cable loses nothing while both ends run,
but what is sent while the other end starts or after it is gone
vanishes without an error.
The two drivers therefore agree on a session before any packet moves,
with hello frames on queue 0,
and the link is reported up only inside a session.

The device counts frames per queue from the moment a queue is made,
on both ends, and tells neither end when the other makes its queue anew.
A sender facing a queue that has already taken frames from an earlier sender
is allowed that many frames too many, and they are lost without an error.
The hello frames therefore carry these counts for every queue,
and a session starts only when they fit on both ends.
An end whose queues do not fit makes them anew, which takes about 0.1 s
and is counted in ``queue_realigns``.
Both ends also make their queues anew whenever a session ends.

A session ends, and the link goes down, when the peer stops its port,
is restarted, is silent for ``peer_timeout_ms``,
or takes no packets for that long.
A new session starts by itself as soon as both ends are back.
Packets sent while there is no session are dropped
and counted in ``tx_no_session_packets`` and in the output errors.

Queues
~~~~~~

A port has up to 3 Rx and 3 Tx queues, the limit of the device.
Tx queue *k* of one Mac is Rx queue *k* of the other;
there is no RSS, the sender chooses the queue.
Packets for a queue the peer did not set up are dropped.

A full Tx queue makes ``rte_eth_tx_burst()`` take fewer packets.
Nothing is dropped on the way:
if the peer does not read, the sender is held back.

Packet size
~~~~~~~~~~~

The MTU can be set up to 65450.
A packet that does not fit in one frame is sent as several frames
and put together again by the receiver.
The receiver chains mbufs when a packet is larger than one mbuf of its pool.

Packing
~~~~~~~

The cable carries about 2.2 million frames per second in each direction,
whatever their size and over all queues together;
one queue alone reaches about 1.7 million.
With frames that are full, that is about 73 Gb/s one way.
To send more small packets than that,
packets of up to 2044 bytes that are handed over in one ``rte_eth_tx_burst()`` call
share frames.
A frame is never kept back for a later call, so packing adds no delay.

Zero copy
~~~~~~~~~

The driver hands mbuf memory to the device instead of copying packets,
when all of the following holds; otherwise the packet is copied.

* The device accepts the memory of the mbuf pool.
  It takes memory below 1 TiB of address space only,
  and DPDK places its memory above that on macOS,
  so the EAL option ``--base-virtaddr=0x8000000000`` is needed.
  Without it the driver says so once and copies.
* Rx: an mbuf of the pool of the queue holds a whole frame,
  that is a data room of ``RTE_PKTMBUF_HEADROOM`` + 4092 bytes or more
  (``--mbuf-size=4224`` in testpmd).
  A packet longer than 4092 bytes then arrives as a chain of mbufs,
  one per frame, whatever the size of an mbuf.
  With an MTU above 4070 this is done only if
  the Rx scatter offload is enabled.
* Tx: the packet is not packed,
  every segment is a direct mbuf with a reference count of 1,
  at least 4 bytes of headroom and at most 4092 bytes of data,
  and the packet has no more segments than it would take frames when copied.
  Such a packet is freed when its last frame has left,
  at a later ``rte_eth_tx_burst()`` call on the queue or when the port stops.

Small packets that are packed are always copied:
sharing frames gains more than a copy costs.

Zero copy saves processor time on both sides.
It does not raise the number of frames per second the cable carries.
``rx_zero_copy_frames`` and ``tx_zero_copy_frames`` count its use.

Link and addresses
~~~~~~~~~~~~~~~~~~

The port has the MAC address of the Thunderbolt interface of the same port.
There is no filter: everything the peer sends arrives,
and promiscuous mode is always on.

Link speed is what macOS states for the cable, 80 Gb/s with Thunderbolt 5.


Limitations
-----------

* The peer must be a Mac running this driver.
* Polling only: there are no Rx interrupts.
* Zero copy needs ``--base-virtaddr`` below 1 TiB, see `Zero copy`_.
* No secondary process support.
* No offloads, flow rules or time stamps.
* A cable that is pulled while the port runs has not been tested.


Testing without a cable
-----------------------

``dev=loop_<name>`` joins two ports of one process back to back
instead of using a Thunderbolt port:
the two ports created with the same name are the two ends.
This loop counts frames as the Thunderbolt RDMA device does,
including the loss of frames when the counts of the two ends do not fit.
The unit tests use it::

   dpdk-test --no-pci --in-memory
   RTE>> thunderbolt_pmd_autotest


Statistics
----------

Besides the basic and per-queue counters, the extended statistics have:

``rx_frame_errors``
  Frames that were damaged, out of order, or did not form a packet.
  Always 0 on a healthy link.

``rx_stale_frames``
  Frames of an earlier session, dropped.

``rx_oversize_packets``
  Packets longer than the MTU of the receiver, dropped.

``tx_no_session_packets``
  Packets dropped because there was no session.

``sessions``, ``peer_lost``
  Sessions started, and sessions ended by the timeout.

``hello_rx``, ``hello_tx``
  Hello frames.

``queue_realigns``
  Times the queues were made anew because their frame counts
  did not fit those of the peer. Happens when one end is restarted.

``rx_frames``, ``tx_frames``
  Data frames. Compared with the packet counters they show how well packing works.

``rx_zero_copy_frames``, ``tx_zero_copy_frames``
  Data frames that were received into, or sent from, mbuf memory.
