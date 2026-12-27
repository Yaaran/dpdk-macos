/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

/*
 * The other end of an Ethernet interface of macOS.
 *
 * The HostIf driver extension gives macOS an Ethernet interface that has no
 * hardware. Its cable ends in this port: what macOS sends on the interface is
 * received here, and what is sent here macOS receives. An application that
 * has a network card to itself forwards between the card and this port to
 * let macOS use the card too.
 *
 * Frames cross in two rings of memory shared with the extension, one for
 * each direction, and are copied once on each side. The extension is called
 * only when it has said that it sleeps.
 */

#include <errno.h>
#include <stdalign.h>
#include <stdlib.h>
#include <string.h>

#include <mach/mach.h>
#include <IOKit/IOKitLib.h>

#include <eal_export.h>
#include <rte_common.h>
#include <rte_log.h>
#include <rte_ether.h>
#include <rte_kvargs.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_stdatomic.h>
#include <ethdev_driver.h>
#include <ethdev_vdev.h>
#include <bus_vdev_driver.h>

#define HOSTIF_ATOMIC __rte_atomic
#include "hostif_abi.h"
#include "rte_pmd_hostif.h"

/* Both atomic implementations must preserve the DriverKit ring layout. */
static_assert(sizeof(RTE_ATOMIC(uint32_t)) == sizeof(uint32_t) &&
		alignof(RTE_ATOMIC(uint32_t)) == alignof(uint32_t), "HostIf 32-bit ABI");
static_assert(sizeof(RTE_ATOMIC(uint64_t)) == sizeof(uint64_t) &&
		alignof(RTE_ATOMIC(uint64_t)) == alignof(uint64_t), "HostIf 64-bit ABI");

RTE_LOG_REGISTER_DEFAULT(hostif_logtype, NOTICE);
#define RTE_LOGTYPE_HOSTIF hostif_logtype
#define HOSTIF_LOG(level, ...) RTE_LOG_LINE(level, HOSTIF, "" __VA_ARGS__)

#define HOSTIF_ARG_MAC "mac"
#define HOSTIF_ARG_FOLLOW "follow"
/* Slots contain Ethernet frames with room for an outer VLAN tag, without FCS. */
#define HOSTIF_L2_LEN (RTE_ETHER_HDR_LEN + RTE_VLAN_HLEN)
static const char * const hostif_args[] = { HOSTIF_ARG_MAC, HOSTIF_ARG_FOLLOW, NULL };

struct hostif_port {
	io_connect_t conn;
	struct hostif_shared *shared;
	mach_vm_address_t shared_addr;
	struct rte_mempool *pool;
	uint16_t port_id;
	bool mac_given;
	bool kick_pending;
	char follow[RTE_ETH_NAME_MAX_LEN]; /* the port whose address and link this one copies */
	bool link_up;
	uint32_t link_speed;
	bool link_full;
	uint32_t want_seen; /* the last choice of macOS that was told */
	RTE_ATOMIC(uint64_t) ipackets, ibytes, ierrors, rx_nombuf;
	RTE_ATOMIC(uint64_t) opackets, obytes, oerrors;
	RTE_ATOMIC(uint64_t) missed_base, missed_previous;
};

static inline void
hostif_stat_add(RTE_ATOMIC(uint64_t) *counter, uint64_t value)
{
	rte_atomic_fetch_add_explicit(counter, value, rte_memory_order_relaxed);
}

static uint16_t
hostif_rx(void *queue, struct rte_mbuf **bufs, uint16_t nb)
{
	struct hostif_port *p = queue;
	struct hostif_shared *sh = p->shared;
	uint32_t tail, waiting;
	uint64_t bytes = 0;
	uint16_t n = 0;

	if (unlikely(sh == NULL))
		return 0;
	tail = rte_atomic_load_explicit(&sh->from_host.tail, rte_memory_order_relaxed);
	waiting = rte_atomic_load_explicit(&sh->from_host.head, rte_memory_order_acquire) - tail;
	if (waiting == 0)
		return 0;
	if (unlikely(waiting > HOSTIF_SLOTS))
		waiting = HOSTIF_SLOTS;
	while (n < nb && waiting > 0) {
		const struct hostif_slot *slot = hostif_slot(sh, 1, tail);
		uint32_t len = slot->len;
		struct rte_mbuf *m;

		if (unlikely(len > HOSTIF_FRAME_MAX)) {
			hostif_stat_add(&p->ierrors, 1);
			tail++;
			waiting--;
			continue;
		}
		m = rte_pktmbuf_alloc(p->pool);
		if (unlikely(m == NULL)) {
			hostif_stat_add(&p->rx_nombuf, 1);
			break;
		}
		if (unlikely(len > rte_pktmbuf_tailroom(m))) {
			rte_pktmbuf_free(m);
			hostif_stat_add(&p->ierrors, 1);
			tail++;
			waiting--;
			continue;
		}
		memcpy(rte_pktmbuf_mtod(m, void *), slot->data, len);
		m->data_len = (uint16_t)len;
		m->pkt_len = len;
		m->port = p->port_id;
		bufs[n++] = m;
		bytes += len;
		tail++;
		waiting--;
	}
	rte_atomic_store_explicit(&sh->from_host.tail, tail, rte_memory_order_release);
	if (n != 0) {
		hostif_stat_add(&p->ipackets, n);
		hostif_stat_add(&p->ibytes, bytes);
	}
	return n;
}

static uint16_t
hostif_tx(void *queue, struct rte_mbuf **bufs, uint16_t nb)
{
	struct hostif_port *p = queue;
	struct hostif_shared *sh = p->shared;
	uint32_t head, room;
	uint64_t bytes = 0;
	uint16_t n = 0, i;

	if (unlikely(sh == NULL))
		return 0;
	head = rte_atomic_load_explicit(&sh->to_host.head, rte_memory_order_relaxed);
	room = HOSTIF_SLOTS -
		(head - rte_atomic_load_explicit(&sh->to_host.tail, rte_memory_order_acquire));
	if (unlikely(room > HOSTIF_SLOTS))
		room = 0;
	for (i = 0; i < nb && room > 0; i++) {
		struct rte_mbuf *m = bufs[i];
		struct hostif_slot *slot;

		if (unlikely(m->pkt_len > HOSTIF_FRAME_MAX)) {
			hostif_stat_add(&p->oerrors, 1);
			continue;
		}
		slot = hostif_slot(sh, 0, head);
		if (likely(m->nb_segs == 1)) {
			memcpy(slot->data, rte_pktmbuf_mtod(m, const void *), m->pkt_len);
		} else {
			/* Copies only what is in more than one piece. */
			const void *data = rte_pktmbuf_read(m, 0, m->pkt_len, slot->data);

			if (data != slot->data)
				memcpy(slot->data, data, m->pkt_len);
		}
		slot->len = m->pkt_len;
		if (unlikely(m->pkt_len < RTE_ETHER_MIN_LEN - RTE_ETHER_CRC_LEN)) {
			/* As a card would: no frame on a cable is shorter. */
			memset(slot->data + m->pkt_len, 0,
				RTE_ETHER_MIN_LEN - RTE_ETHER_CRC_LEN - m->pkt_len);
			slot->len = RTE_ETHER_MIN_LEN - RTE_ETHER_CRC_LEN;
		}
		bytes += slot->len;
		head++;
		room--;
		n++;
	}
	/* What was looked at is taken, sent or not; the rest stays the caller's. */
	rte_pktmbuf_free_bulk(bufs, i);
	if (n > 0) {
		rte_atomic_store_explicit(&sh->to_host.head, head, rte_memory_order_seq_cst);
		hostif_stat_add(&p->opackets, n);
		hostif_stat_add(&p->obytes, bytes);
		if (rte_atomic_load_explicit(&sh->host_sleeps, rte_memory_order_seq_cst) != 0 &&
				rte_atomic_exchange_explicit(&sh->host_sleeps, 0,
					rte_memory_order_seq_cst) != 0)
			p->kick_pending = true;
	}
	/* After a failed wakeup the ring can be full until the next kick. */
	if (unlikely(p->kick_pending))
		p->kick_pending = IOConnectCallScalarMethod(p->conn, HOSTIF_KICK,
				NULL, 0, NULL, NULL) != KERN_SUCCESS;
	return i;
}

/* The port this one copies, if it is there. */
static bool
hostif_followed(const struct hostif_port *p, uint16_t *port_id)
{
	return p->follow[0] != '\0' && rte_eth_dev_get_port_by_name(p->follow, port_id) == 0;
}

/* The extension owns this counter and keeps it across client connections. */
static uint64_t
hostif_missed(const struct hostif_port *p)
{
	uint64_t base, current;

	if (p->shared == NULL)
		return rte_atomic_load_explicit(&p->missed_previous, rte_memory_order_relaxed);
	/* Sample the extension after the load used by any concurrent reset. */
	base = rte_atomic_load_explicit(&p->missed_base, rte_memory_order_acquire);
	current = rte_atomic_load_explicit(&p->shared->drop_from_host, rte_memory_order_relaxed);
	return current - base;
}

static void
hostif_close_conn(struct hostif_port *p)
{
	rte_atomic_store_explicit(&p->missed_previous, hostif_missed(p), rte_memory_order_relaxed);
	if (p->shared_addr != 0)
		IOConnectUnmapMemory64(p->conn, HOSTIF_MEM_SHARED, mach_task_self(), p->shared_addr);
	p->shared_addr = 0;
	p->shared = NULL;
	p->kick_pending = false;
	if (p->conn != IO_OBJECT_NULL)
		IOServiceClose(p->conn);
	p->conn = IO_OBJECT_NULL;
}

static int
hostif_open_conn(struct hostif_port *p)
{
	uint64_t out[3] = { 0 };
	uint32_t nb_out = 3;
	io_service_t service;
	kern_return_t kr;

	if (p->conn != IO_OBJECT_NULL)
		return 0;
	service = IOServiceGetMatchingService(kIOMainPortDefault,
		IOServiceNameMatching(HOSTIF_SERVICE));
	if (service == IO_OBJECT_NULL) {
		HOSTIF_LOG(ERR, "The HostIf driver extension is not running");
		return -ENODEV;
	}
	kr = IOServiceOpen(service, mach_task_self(), 0, &p->conn);
	IOObjectRelease(service);
	if (kr != KERN_SUCCESS) {
		HOSTIF_LOG(ERR, "Cannot open the HostIf extension: 0x%x", kr);
		p->conn = IO_OBJECT_NULL;
		return -EBUSY;
	}
	kr = IOConnectCallScalarMethod(p->conn, HOSTIF_INFO, NULL, 0, out, &nb_out);
	if (kr != KERN_SUCCESS || out[0] != HOSTIF_ABI_VERSION || out[1] != HOSTIF_SLOTS ||
			out[2] != HOSTIF_SLOT_SIZE) {
		HOSTIF_LOG(ERR, "The HostIf extension speaks another version");
		hostif_close_conn(p);
		return -EPROTO;
	}
	return 0;
}

/* The rings of the interface this process is the other end of: after HOSTIF_ATTACH. */
static int
hostif_map(struct hostif_port *p)
{
	mach_vm_address_t addr = 0;
	mach_vm_size_t size = 0;
	uint64_t current, previous;
	kern_return_t kr;

	if (p->shared != NULL)
		return 0;
	kr = IOConnectMapMemory64(p->conn, HOSTIF_MEM_SHARED, mach_task_self(), &addr,
		&size, kIOMapAnywhere);
	if (kr != KERN_SUCCESS) {
		HOSTIF_LOG(ERR, "Cannot map the rings of the HostIf extension: 0x%x", kr);
		hostif_close_conn(p);
		return -ENOMEM;
	}
	p->shared_addr = addr;
	if (size < HOSTIF_SHARED_BYTES) {
		HOSTIF_LOG(ERR, "The HostIf ring mapping is too small");
		hostif_close_conn(p);
		return -EPROTO;
	}
	p->shared = (struct hostif_shared *)(uintptr_t)addr;
	/* Carry forward only drops observed while this port was attached. */
	previous = rte_atomic_load_explicit(&p->missed_previous, rte_memory_order_relaxed);
	current = rte_atomic_load_explicit(&p->shared->drop_from_host, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&p->missed_base, current - previous, rte_memory_order_release);
	return 0;
}

/* What a port can do, in the words of the extension. */
static uint32_t
hostif_caps(uint16_t port)
{
	static const struct {
		uint32_t dpdk, cap;
	} map[] = {
		{ RTE_ETH_LINK_SPEED_10M_HD, HOSTIF_CAP_10_HALF }, { RTE_ETH_LINK_SPEED_10M, HOSTIF_CAP_10_FULL },
		{ RTE_ETH_LINK_SPEED_100M_HD, HOSTIF_CAP_100_HALF }, { RTE_ETH_LINK_SPEED_100M, HOSTIF_CAP_100_FULL },
		{ RTE_ETH_LINK_SPEED_1G, HOSTIF_CAP_1G }, { RTE_ETH_LINK_SPEED_2_5G, HOSTIF_CAP_2_5G },
		{ RTE_ETH_LINK_SPEED_5G, HOSTIF_CAP_5G }, { RTE_ETH_LINK_SPEED_10G, HOSTIF_CAP_10G },
		{ RTE_ETH_LINK_SPEED_25G, HOSTIF_CAP_25G }, { RTE_ETH_LINK_SPEED_40G, HOSTIF_CAP_40G },
		{ RTE_ETH_LINK_SPEED_50G, HOSTIF_CAP_50G }, { RTE_ETH_LINK_SPEED_100G, HOSTIF_CAP_100G },
	};
	struct rte_eth_dev_info info;
	struct rte_eth_fc_conf fc;
	uint32_t caps = 0;
	unsigned int i;

	if (rte_eth_dev_info_get(port, &info) != 0)
		return 0;
	for (i = 0; i < RTE_DIM(map); i++)
		if ((info.speed_capa & map[i].dpdk) != 0)
			caps |= map[i].cap;
	memset(&fc, 0, sizeof(fc));
	if (caps != 0 && rte_eth_dev_flow_ctrl_get(port, &fc) == 0 && fc.mode != RTE_ETH_FC_NONE)
		caps |= HOSTIF_CAP_FLOW;
	return caps;
}

RTE_EXPORT_SYMBOL(rte_pmd_hostif_wanted)
int
rte_pmd_hostif_wanted(uint16_t port_id, uint32_t *speed, uint32_t *full_duplex)
{
	struct rte_eth_dev *dev;
	struct hostif_port *p;
	uint32_t seq;

	if (!rte_eth_dev_is_valid_port(port_id))
		return -ENODEV;
	dev = &rte_eth_devices[port_id];
	if (dev->device == NULL || dev->device->driver == NULL ||
			strcmp(dev->device->driver->name, "net_hostif") != 0)
		return -ENOTSUP;
	p = dev->data->dev_private;
	if (p->shared == NULL)
		return 0;
	seq = rte_atomic_load_explicit(&p->shared->want_seq, rte_memory_order_acquire);
	if (seq == p->want_seen)
		return 0;
	p->want_seen = seq;
	*speed = rte_atomic_load_explicit(&p->shared->want_speed, rte_memory_order_relaxed);
	*full_duplex = rte_atomic_load_explicit(&p->shared->want_duplex, rte_memory_order_relaxed);
	return 1;
}

static int
hostif_link_update(struct rte_eth_dev *dev, int wait __rte_unused)
{
	struct hostif_port *p = dev->data->dev_private;
	struct rte_eth_link link = {
		.link_duplex = RTE_ETH_LINK_FULL_DUPLEX,
		.link_autoneg = RTE_ETH_LINK_FIXED,
		.link_speed = RTE_ETH_SPEED_NUM_1G,
		.link_status = dev->data->dev_started ? RTE_ETH_LINK_UP : RTE_ETH_LINK_DOWN,
	};
	uint16_t followed;

	if (dev->data->dev_started && p->follow[0] != '\0') {
		struct rte_eth_link theirs;

		link.link_status = RTE_ETH_LINK_DOWN;
		if (hostif_followed(p, &followed) &&
				rte_eth_link_get_nowait(followed, &theirs) == 0) {
			link.link_status = theirs.link_status;
			if (theirs.link_status && theirs.link_speed != RTE_ETH_SPEED_NUM_NONE &&
					theirs.link_speed != RTE_ETH_SPEED_NUM_UNKNOWN) {
				link.link_speed = theirs.link_speed;
				link.link_duplex = theirs.link_duplex;
				link.link_autoneg = theirs.link_autoneg;
			}
		}
	}
	if (p->conn != IO_OBJECT_NULL && dev->data->dev_started &&
			((bool)link.link_status != p->link_up ||
			(link.link_status && (link.link_speed != p->link_speed ||
			(link.link_duplex == RTE_ETH_LINK_FULL_DUPLEX) != p->link_full)))) {
		uint64_t in[3] = { link.link_status, link.link_speed,
			link.link_duplex == RTE_ETH_LINK_FULL_DUPLEX };

		/* macOS sees the cable of the card it shares. */
		if (IOConnectCallScalarMethod(p->conn, HOSTIF_LINK, in, 3, NULL, NULL) ==
				KERN_SUCCESS) {
			p->link_up = link.link_status;
			p->link_speed = link.link_speed;
			p->link_full = link.link_duplex == RTE_ETH_LINK_FULL_DUPLEX;
		}
	}
	return rte_eth_linkstatus_set(dev, &link);
}

static bool
hostif_rx_room(struct rte_mempool *pool, uint16_t mtu)
{
	return rte_pktmbuf_data_room_size(pool) >= RTE_PKTMBUF_HEADROOM + mtu + HOSTIF_L2_LEN;
}

static int
hostif_start(struct rte_eth_dev *dev)
{
	struct hostif_port *p = dev->data->dev_private;
	struct rte_ether_addr *mac = &dev->data->mac_addrs[0];
	uint64_t in[4] = { 0, 1000, 0, 1 };
	uint16_t followed;
	kern_return_t kr;
	int ret, i;

	/* Reconfiguration may retain the old queue while increasing the MTU. */
	if (dev->data->nb_rx_queues != 0 &&
			(p->pool == NULL || !hostif_rx_room(p->pool, dev->data->mtu)))
		return -EINVAL;
	if (dev->data->nb_tx_queues != 0 && dev->data->tx_queues[0] == NULL)
		return -EINVAL;

	if (hostif_followed(p, &followed)) {
		struct rte_eth_link theirs;

		/* macOS is the host: its interface has the card's own address. */
		if (!p->mac_given && rte_eth_macaddr_get(followed, mac) != 0)
			return -EIO;
		if (rte_eth_link_get_nowait(followed, &theirs) == 0 && theirs.link_status &&
				theirs.link_speed != RTE_ETH_SPEED_NUM_UNKNOWN) {
			in[1] = theirs.link_speed;
			in[3] = theirs.link_duplex == RTE_ETH_LINK_FULL_DUPLEX;
		}
		/* macOS is shown what the card can do, and nothing it cannot. */
		in[2] = hostif_caps(followed);
	} else if (p->follow[0] != '\0') {
		HOSTIF_LOG(ERR, "No port %s to follow", p->follow);
		return -ENODEV;
	}
	ret = hostif_open_conn(p);
	if (ret < 0)
		return ret;
	for (i = 0; i < RTE_ETHER_ADDR_LEN; i++)
		in[0] |= (uint64_t)mac->addr_bytes[i] << (8 * i);
	kr = IOConnectCallScalarMethod(p->conn, HOSTIF_ATTACH, in, 4, NULL, NULL);
	if (kr != KERN_SUCCESS) {
		HOSTIF_LOG(ERR, "The HostIf extension did not make the interface: 0x%x%s", kr,
			kr == kIOReturnExclusiveAccess ?
			" (another process is the other end of the one with this address)" : "");
		hostif_close_conn(p);
		return -EIO;
	}
	ret = hostif_map(p);
	if (ret < 0)
		return ret;
	p->link_up = true;
	p->link_speed = (uint32_t)in[1];
	p->link_full = in[3] != 0;
	p->want_seen = rte_atomic_load_explicit(&p->shared->want_seq, rte_memory_order_acquire);
	if (dev->data->nb_rx_queues != 0)
		dev->data->rx_queue_state[0] = RTE_ETH_QUEUE_STATE_STARTED;
	if (dev->data->nb_tx_queues != 0)
		dev->data->tx_queue_state[0] = RTE_ETH_QUEUE_STATE_STARTED;
	dev->data->dev_started = 1;
	/* Its answer says whether the link changed, not whether this worked. */
	hostif_link_update(dev, 0);
	return 0;
}

static int
hostif_stop(struct rte_eth_dev *dev)
{
	struct hostif_port *p = dev->data->dev_private;
	uint64_t in[2] = { 0, 0 };
	int ret = 0;

	dev->data->dev_started = 0;
	if (p->conn != IO_OBJECT_NULL &&
			IOConnectCallScalarMethod(p->conn, HOSTIF_LINK, in, 2, NULL, NULL) !=
			KERN_SUCCESS) {
		/* Closing the client also takes the macOS link down. */
		hostif_close_conn(p);
		ret = -EIO;
	}
	p->link_up = false;
	dev->data->rx_queue_state[0] = RTE_ETH_QUEUE_STATE_STOPPED;
	dev->data->tx_queue_state[0] = RTE_ETH_QUEUE_STATE_STOPPED;
	hostif_link_update(dev, 0);
	return ret;
}

static int
hostif_close(struct rte_eth_dev *dev)
{
	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;
	hostif_close_conn(dev->data->dev_private);
	return 0;
}

static int
hostif_configure(struct rte_eth_dev *dev __rte_unused)
{
	return 0;
}

static int
hostif_info(struct rte_eth_dev *dev __rte_unused, struct rte_eth_dev_info *info)
{
	info->max_mac_addrs = 1;
	info->max_rx_pktlen = HOSTIF_FRAME_MAX + RTE_ETHER_CRC_LEN;
	info->max_mtu = HOSTIF_FRAME_MAX - HOSTIF_L2_LEN;
	info->min_mtu = RTE_ETHER_MIN_MTU;
	info->max_rx_queues = 1;
	info->max_tx_queues = 1;
	info->min_rx_bufsize = 0;
	info->tx_offload_capa = RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
	return 0;
}

static int
hostif_rx_queue_setup(struct rte_eth_dev *dev, uint16_t id, uint16_t nb_desc __rte_unused,
	unsigned int socket __rte_unused, const struct rte_eth_rxconf *conf __rte_unused,
	struct rte_mempool *pool)
{
	struct hostif_port *p = dev->data->dev_private;

	if (!hostif_rx_room(pool, dev->data->mtu))
		return -EINVAL;
	p->pool = pool;
	dev->data->rx_queues[id] = p;
	return 0;
}

static void
hostif_rx_queue_release(struct rte_eth_dev *dev, uint16_t id __rte_unused)
{
	struct hostif_port *p = dev->data->dev_private;

	p->pool = NULL;
}

static int
hostif_tx_queue_setup(struct rte_eth_dev *dev, uint16_t id, uint16_t nb_desc __rte_unused,
	unsigned int socket __rte_unused, const struct rte_eth_txconf *conf __rte_unused)
{
	dev->data->tx_queues[id] = dev->data->dev_private;
	return 0;
}

static int
hostif_mtu_set(struct rte_eth_dev *dev, uint16_t mtu)
{
	const struct hostif_port *p = dev->data->dev_private;

	if (p->pool != NULL && !hostif_rx_room(p->pool, mtu))
		return -EINVAL;
	return 0;
}

static int
hostif_noop(struct rte_eth_dev *dev __rte_unused)
{
	return 0;
}

static int
hostif_stats_get(struct rte_eth_dev *dev, struct rte_eth_stats *stats,
	struct eth_queue_stats *qstats)
{
	const struct hostif_port *p = dev->data->dev_private;

	stats->ipackets = rte_atomic_load_explicit(&p->ipackets, rte_memory_order_relaxed);
	stats->ibytes = rte_atomic_load_explicit(&p->ibytes, rte_memory_order_relaxed);
	stats->opackets = rte_atomic_load_explicit(&p->opackets, rte_memory_order_relaxed);
	stats->obytes = rte_atomic_load_explicit(&p->obytes, rte_memory_order_relaxed);
	stats->oerrors = rte_atomic_load_explicit(&p->oerrors, rte_memory_order_relaxed);
	stats->ierrors = rte_atomic_load_explicit(&p->ierrors, rte_memory_order_relaxed);
	stats->rx_nombuf = rte_atomic_load_explicit(&p->rx_nombuf, rte_memory_order_relaxed);
	stats->imissed = hostif_missed(p);
	if (qstats != NULL) {
		qstats[0].q_ipackets = stats->ipackets;
		qstats[0].q_ibytes = stats->ibytes;
		qstats[0].q_opackets = stats->opackets;
		qstats[0].q_obytes = stats->obytes;
	}
	return 0;
}

static int
hostif_stats_reset(struct rte_eth_dev *dev)
{
	struct hostif_port *p = dev->data->dev_private;

	rte_atomic_store_explicit(&p->ipackets, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&p->ibytes, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&p->opackets, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&p->obytes, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&p->oerrors, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&p->ierrors, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&p->rx_nombuf, 0, rte_memory_order_relaxed);
	if (p->shared != NULL) {
		uint64_t current = rte_atomic_load_explicit(&p->shared->drop_from_host,
				rte_memory_order_relaxed);

		rte_atomic_store_explicit(&p->missed_base, current, rte_memory_order_release);
	} else {
		rte_atomic_store_explicit(&p->missed_previous, 0, rte_memory_order_relaxed);
	}
	return 0;
}

static const struct eth_dev_ops hostif_ops = {
	.dev_configure = hostif_configure,
	.dev_start = hostif_start,
	.dev_stop = hostif_stop,
	.dev_close = hostif_close,
	.dev_infos_get = hostif_info,
	.rx_queue_setup = hostif_rx_queue_setup,
	.rx_queue_release = hostif_rx_queue_release,
	.tx_queue_setup = hostif_tx_queue_setup,
	.link_update = hostif_link_update,
	.mtu_set = hostif_mtu_set,
	.promiscuous_enable = hostif_noop,
	.promiscuous_disable = hostif_noop,
	.allmulticast_enable = hostif_noop,
	.allmulticast_disable = hostif_noop,
	.stats_get = hostif_stats_get,
	.stats_reset = hostif_stats_reset,
};

static int
hostif_arg_mac(const char *key __rte_unused, const char *value, void *arg)
{
	if (rte_ether_unformat_addr(value, arg) < 0 || !rte_is_valid_assigned_ether_addr(arg))
		return -EINVAL;
	return 0;
}

static int
hostif_arg_follow(const char *key __rte_unused, const char *value, void *arg)
{
	if (*value == '\0')
		return -EINVAL;
	return strlcpy(arg, value, RTE_ETH_NAME_MAX_LEN) < RTE_ETH_NAME_MAX_LEN ? 0 : -EINVAL;
}

/* Link updates query the next port recursively. Reject a cycle at probe time. */
static bool
hostif_follow_cycle(const char *name, const char *follow)
{
	unsigned int i;

	for (i = 0; i < RTE_MAX_ETHPORTS; i++) {
		const struct hostif_port *p;
		uint16_t id;

		if (strcmp(name, follow) == 0)
			return true;
		if (*follow == '\0' || rte_eth_dev_get_port_by_name(follow, &id) != 0 ||
				rte_eth_devices[id].dev_ops != &hostif_ops)
			return false;
		p = rte_eth_devices[id].data->dev_private;
		follow = p->follow;
	}
	return true;
}

static int
hostif_probe(struct rte_vdev_device *vdev)
{
	const char *name = rte_vdev_device_name(vdev);
	struct rte_ether_addr mac = { 0 };
	struct rte_kvargs *args = NULL;
	struct rte_eth_dev *dev;
	struct hostif_port *p;
	char follow[RTE_ETH_NAME_MAX_LEN] = "";

	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		HOSTIF_LOG(ERR, "%s: only the primary process is the other end", name);
		return -ENOTSUP;
	}
	if (rte_vdev_device_args(vdev) != NULL) {
		args = rte_kvargs_parse(rte_vdev_device_args(vdev), hostif_args);
		if (args == NULL)
			return -EINVAL;
		if (rte_kvargs_process(args, HOSTIF_ARG_MAC, hostif_arg_mac, &mac) < 0 ||
				rte_kvargs_count(args, HOSTIF_ARG_MAC) > 1 ||
				rte_kvargs_count(args, HOSTIF_ARG_FOLLOW) > 1 ||
				rte_kvargs_process(args, HOSTIF_ARG_FOLLOW, hostif_arg_follow,
					follow) < 0 ||
				hostif_follow_cycle(name, follow)) {
			HOSTIF_LOG(ERR, "%s: bad %s or %s", name, HOSTIF_ARG_MAC,
				HOSTIF_ARG_FOLLOW);
			rte_kvargs_free(args);
			return -EINVAL;
		}
		rte_kvargs_free(args);
	}
	dev = rte_eth_vdev_allocate(vdev, sizeof(*p));
	if (dev == NULL)
		return -ENOMEM;
	p = dev->data->dev_private;
	p->port_id = dev->data->port_id;
	p->mac_given = !rte_is_zero_ether_addr(&mac);
	strlcpy(p->follow, follow, sizeof(p->follow));
	dev->data->mac_addrs = rte_zmalloc_socket(name, sizeof(struct rte_ether_addr), 0,
		vdev->device.numa_node);
	if (dev->data->mac_addrs == NULL) {
		rte_eth_dev_release_port(dev);
		return -ENOMEM;
	}
	if (p->mac_given)
		dev->data->mac_addrs[0] = mac;
	else
		rte_eth_random_addr(dev->data->mac_addrs[0].addr_bytes);
	dev->dev_ops = &hostif_ops;
	dev->rx_pkt_burst = hostif_rx;
	dev->tx_pkt_burst = hostif_tx;
	dev->data->dev_flags |= RTE_ETH_DEV_AUTOFILL_QUEUE_XSTATS;
	rte_eth_dev_probing_finish(dev);
	return 0;
}

static int
hostif_remove(struct rte_vdev_device *vdev)
{
	struct rte_eth_dev *dev = rte_eth_dev_allocated(rte_vdev_device_name(vdev));

	if (dev == NULL)
		return 0;
	hostif_close(dev);
	return rte_eth_dev_release_port(dev);
}

static struct rte_vdev_driver hostif_driver = {
	.probe = hostif_probe,
	.remove = hostif_remove,
};

RTE_PMD_REGISTER_VDEV(net_hostif, hostif_driver);
RTE_PMD_REGISTER_PARAM_STRING(net_hostif,
	HOSTIF_ARG_MAC "=<address> "
	HOSTIF_ARG_FOLLOW "=<port name>");
