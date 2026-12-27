/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

/*
 * Ethernet over a Thunderbolt cable between two Macs.
 *
 * Both ends run this driver. Packets travel in ring frames of at most
 * TBT_FRAME_SIZE bytes; a packet longer than one frame is split.
 *
 * The cable is lossless only while both ends are up: frames sent while
 * the peer starts or after it is gone vanish without any error. So the
 * ends first agree on a session with hello frames on queue 0, and data
 * moves only inside a session:
 *
 *   DOWN   cable out, or port stopped: no queues exist.
 *   HELLO  queues exist; hello frames are sent until one arrives that
 *          names our own session number.
 *   UP     data moves. Hello frames go on as a keepalive.
 *
 * A session ends when the peer shows a new session number, says bye,
 * is silent for too long, or stops taking frames.
 */

#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include <rte_alarm.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_eal_paging.h>
#include <rte_ether.h>
#include <rte_kvargs.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_random.h>
#include <rte_spinlock.h>
#include <rte_stdatomic.h>
#include <ethdev_driver.h>
#include <ethdev_vdev.h>
#include <bus_vdev_driver.h>

#include "tbt_pipe.h"
#include "tbt_log.h"

RTE_LOG_REGISTER_DEFAULT(tbt_logtype, NOTICE);

#define TBT_ARG_DEV "dev"
#define TBT_ARG_PEER_TIMEOUT "peer_timeout_ms"
#define TBT_ARG_PACK "pack"
#define TBT_ARG_ZERO_COPY "zero_copy"
#define TBT_ARG_BYE "bye"

static const char * const tbt_valid_args[] = {
	TBT_ARG_DEV,
	TBT_ARG_PEER_TIMEOUT,
	TBT_ARG_PACK,
	TBT_ARG_ZERO_COPY,
	TBT_ARG_BYE,
	NULL
};

/* Frame header, in front of every frame. */
struct __rte_packed_begin tbt_hdr {
	uint8_t type;      /* TBT_T_* | TBT_F_* */
	uint8_t session;   /* low byte of the receiver's session number */
	rte_le16_t seq;    /* per queue, data frames only */
} __rte_packed_end;

#define TBT_F_FIRST 0x01 /* first frame of a packet */
#define TBT_F_LAST  0x02 /* last frame of a packet */
#define TBT_F_PACKED 0x04 /* whole packets, each behind a 16-bit length */
#define TBT_T_MASK  0xf0
#define TBT_T_DATA  0x00
#define TBT_T_HELLO 0x10
#define TBT_F_LOOKING 0x01 /* hello: sent while looking for a session */
#define TBT_T_BYE   0x20

#define TBT_HELLO_MAGIC 0x74627431 /* "tbt1" */
#define TBT_HELLO_VERSION 2

struct __rte_packed_begin tbt_hello {
	struct tbt_hdr hdr;
	rte_le32_t magic;
	rte_le16_t version;
	rte_le16_t nb_rx_queues;
	rte_le32_t epoch;      /* sender's session number, never 0 */
	rte_le32_t peer_epoch; /* session number the sender last heard, or 0 */
	rte_le32_t mtu;
	rte_le32_t caps;       /* TBT_CAP_* */
	uint8_t mac[RTE_ETHER_ADDR_LEN];
	/*
	 * Frames the sender has sent on, and taken from, each of its queues
	 * since it made them, modulo 65536. See tbt_queues_aligned().
	 */
	rte_le16_t sent[TBT_PIPE_MAX_QUEUES];
	rte_le16_t taken[TBT_PIPE_MAX_QUEUES];
} __rte_packed_end;

#define TBT_CAP_PACK 0x1 /* reads packed frames */

#define TBT_HDR_LEN sizeof(struct tbt_hdr)
#define TBT_PAYLOAD_MAX (TBT_FRAME_SIZE - TBT_HDR_LEN)
#define TBT_MAX_FRAGS 16
#define TBT_PACK_HDR_LEN sizeof(rte_le16_t)
/* Packets up to this size are packed: at least two fit in a frame. */
#define TBT_PACK_MAX (TBT_PAYLOAD_MAX / 2 - TBT_PACK_HDR_LEN)
#define TBT_MAX_PKT_LEN (TBT_MAX_FRAGS * TBT_PAYLOAD_MAX)
/* No CRC travels on the cable. Room for two VLAN tags. */
#define TBT_ETH_OVERHEAD (RTE_ETHER_HDR_LEN + 2 * RTE_VLAN_HLEN)
#define TBT_MAX_MTU (TBT_MAX_PKT_LEN - TBT_ETH_OVERHEAD)

#define TBT_MIN_DESC 16
#define TBT_DEF_DESC 256
#define TBT_RX_BURST_MAX 32

#define TBT_TICK_US 100000
#define TBT_KEEPALIVE_MS 250
#define TBT_DEF_PEER_TIMEOUT_MS 2000
/* Hello frames waiting in the send queue while no session exists. */
#define TBT_HELLO_PENDING_MAX 2

/* How far a sender may be ahead of what its receiver has taken when a session starts. */
#define TBT_ALIGN_SLACK 64

/* Registered mbuf memory: ranges, and the pools they were made for. */
#define TBT_MEM_MAX 128
#define TBT_POOL_MAX 16

/* Where a frame starts in an mbuf that is posted for receive. */
#define TBT_RX_MBUF_OFF (RTE_PKTMBUF_HEADROOM - TBT_HDR_LEN)

enum tbt_state {
	TBT_DOWN,
	TBT_HELLO,
	TBT_UP,
};

struct tbt_port;

struct __rte_cache_aligned tbt_rxq {
	rte_spinlock_t lock;
	struct tbt_port *port;
	struct rte_mempool *mp;
	uint8_t *frames;        /* depth frames, private to the queue */
	struct rte_mbuf **mbufs; /* zero-copy: the mbuf posted in each slot */
	void *mem;              /* registration of the frames */
	uint32_t key;
	uint16_t id;
	uint16_t depth;
	uint16_t mem_hint;
	bool zc;                /* frames arrive in mbufs */
	uint32_t posts;         /* frames given to the pipe since it was started */
	uint16_t next_seq;
	bool seq_valid;
	bool skip;              /* drop frames up to the next first frame */
	uint32_t session_gen;   /* session the packet state belongs to */
	struct rte_mbuf *head;  /* packet being put together */
	struct rte_mbuf *tail;
	struct tbt_comp comp[TBT_RX_BURST_MAX]; /* frames taken from the pipe, not all read yet */
	uint16_t comp_n;
	uint16_t comp_i;
	uint32_t frame_off;     /* nonzero: where to go on in a packed frame */
	struct rte_mbuf *held[TBT_RX_BURST_MAX]; /* read while the application did not */
	uint16_t nb_held;
	uint16_t held_next;
	uint64_t polls;
	uint64_t last_rx_tsc;
	uint64_t pkts;
	uint64_t bytes;
	uint64_t errors;        /* frames that broke the packet format or order */
	uint64_t stale;         /* frames of another session */
	uint64_t nb_frames;     /* data frames read */
	uint64_t session_frames; /* nb_frames when the session began */
	uint64_t zc_frames;     /* frames handed on without a copy */
	uint64_t oversize;
	uint64_t nombuf;
};

struct __rte_cache_aligned tbt_txq {
	rte_spinlock_t lock;
	struct tbt_port *port;
	uint8_t *frames;
	struct rte_mbuf **held; /* per slot: packet to free when the frame has left */
	void *mem;
	uint32_t key;
	uint16_t id;
	uint16_t depth;
	uint16_t mem_hint;
	uint16_t seq;
	uint32_t posted;        /* frames handed to the pipe */
	uint32_t done;          /* frames that left */
	uint32_t tick_done;
	uint32_t stall_ticks;
	uint64_t pkts;
	uint64_t bytes;
	uint64_t errors;
	uint64_t no_session;    /* packets dropped for want of a session */
	uint64_t nb_frames;     /* data frames sent */
	uint64_t zc_frames;     /* frames sent from mbuf memory */
};

struct tbt_port {
	struct rte_eth_dev *dev;
	struct tbt_pipe *pipe;
	struct tbt_pipe_info info;
	char name[32];                /* RDMA device name */
	RTE_ATOMIC(int) state;
	RTE_ATOMIC(uint32_t) session_gen;
	RTE_ATOMIC(bool) lsc_pending;
	RTE_ATOMIC(bool) renew;       /* queues must be made anew before the next session */
	bool started;
	uint16_t nb_queues;           /* queues of the pipe */
	uint16_t rx_depth;
	uint16_t tx_depth;
	uint32_t peer_timeout_ms;
	uint32_t pack;                /* devarg: pack small packets */
	uint32_t zero_copy;           /* devarg: use mbuf memory for frames where possible */
	uint32_t bye;                 /* devarg: tell the peer when the port stops */
	uint32_t speed_mbps;
	bool zc_warned;

	/*
	 * Registered mbuf memory. Entries are added under mem_lock and do not
	 * change while a queue can run; a count is published after its entry.
	 */
	rte_spinlock_t mem_lock;
	RTE_ATOMIC(uint16_t) nb_mem;
	RTE_ATOMIC(uint16_t) nb_pool;
	struct {
		uintptr_t start;
		uintptr_t end;
		uint32_t key;
	} mem[TBT_MEM_MAX];
	struct {
		struct rte_mempool *mp;
		bool ok;
	} pool[TBT_POOL_MAX];

	rte_spinlock_t ctl_lock;      /* session fields below */
	uint32_t epoch;
	uint32_t peer_epoch;
	uint8_t rx_session;
	uint8_t tx_session;
	uint16_t peer_nb_rx_queues;
	uint32_t peer_mtu;
	uint32_t peer_caps;
	bool tx_pack;                 /* this session packs */
	struct rte_ether_addr peer_mac;

	uint64_t last_hello_tsc;
	uint64_t session_tsc;
	uint64_t seen_polls;
	uint64_t sessions;
	uint64_t peer_lost;
	uint64_t hello_rx;
	uint64_t hello_tx;
	uint64_t realigns;
};

static void tbt_tick(void *arg);

static inline uint64_t
tbt_ms_to_tsc(uint64_t ms)
{
	return ms * rte_get_tsc_hz() / 1000;
}

static inline uint16_t
tbt_tx_room(const struct tbt_txq *q)
{
	return q->depth - (uint16_t)(q->posted - q->done);
}

/* The key of registered memory that holds [addr, addr + len). */
static inline bool
tbt_mem_key(struct tbt_port *port, const void *addr, uint32_t len, uint16_t *hint, uint32_t *key)
{
	uint16_t n = rte_atomic_load_explicit(&port->nb_mem, rte_memory_order_acquire);
	uintptr_t a = (uintptr_t)addr;
	uint16_t i = *hint;

	if (likely(i < n && a >= port->mem[i].start && a + len <= port->mem[i].end)) {
		*key = port->mem[i].key;
		return true;
	}
	for (i = 0; i < n; i++) {
		if (a >= port->mem[i].start && a + len <= port->mem[i].end) {
			*hint = i;
			*key = port->mem[i].key;
			return true;
		}
	}
	return false;
}

struct tbt_pool_reg {
	struct tbt_port *port;
	int ret;
};

static void
tbt_pool_chunk(struct rte_mempool *mp __rte_unused, void *opaque, struct rte_mempool_memhdr *hdr,
		unsigned int idx __rte_unused)
{
	struct tbt_pool_reg *reg = opaque;
	struct tbt_port *port = reg->port;
	size_t pg = rte_mem_page_size();
	uintptr_t start = RTE_ALIGN_FLOOR((uintptr_t)hdr->addr, pg);
	uintptr_t end = RTE_ALIGN_CEIL((uintptr_t)hdr->addr + hdr->len, pg);
	uint16_t n = rte_atomic_load_explicit(&port->nb_mem, rte_memory_order_relaxed);
	void *handle;

	if (reg->ret != 0)
		return;
	if (n == TBT_MEM_MAX) {
		reg->ret = -ENOSPC;
		return;
	}
	/* The device takes whole pages; those around a chunk are of the same heap. */
	reg->ret = tbt_pipe_mem_register(port->pipe, (void *)start, end - start, &handle,
			&port->mem[n].key);
	if (reg->ret != 0)
		return;
	port->mem[n].start = start;
	port->mem[n].end = end;
	rte_atomic_store_explicit(&port->nb_mem, n + 1, rte_memory_order_release);
}

/*
 * Can frames be sent from, and received into, mbufs of this pool?
 * Its memory is registered when first asked.
 */
static bool
tbt_pool_usable(struct tbt_port *port, struct rte_mempool *mp)
{
	uint16_t i, n = rte_atomic_load_explicit(&port->nb_pool, rte_memory_order_acquire);
	struct tbt_pool_reg reg = { .port = port };
	bool ok = false;

	for (i = 0; i < n; i++)
		if (port->pool[i].mp == mp)
			return port->pool[i].ok;

	rte_spinlock_lock(&port->mem_lock);
	n = rte_atomic_load_explicit(&port->nb_pool, rte_memory_order_relaxed);
	for (i = 0; i < n; i++) {
		if (port->pool[i].mp == mp) {
			ok = port->pool[i].ok;
			goto out;
		}
	}
	if (n == TBT_POOL_MAX)
		goto out;
	rte_mempool_mem_iter(mp, tbt_pool_chunk, &reg);
	ok = reg.ret == 0;
	if (!ok && !port->zc_warned) {
		port->zc_warned = true;
		TBT_LOG(NOTICE, "%s: the device does not take the memory of pool %s (%s), "
			"its packets are copied%s", port->name, mp->name, rte_strerror(-reg.ret),
			reg.ret == -ENOMEM ? ": it takes memory below 1 TiB only, "
			"try --base-virtaddr=0x8000000000" : "");
	}
	port->pool[n].mp = mp;
	port->pool[n].ok = ok;
	rte_atomic_store_explicit(&port->nb_pool, n + 1, rte_memory_order_release);
out:
	rte_spinlock_unlock(&port->mem_lock);
	return ok;
}

static void
tbt_tx_reap(struct tbt_txq *q)
{
	struct tbt_comp comp[TBT_RX_BURST_MAX];
	int i, n;

	while (q->posted != q->done) {
		n = tbt_pipe_poll_tx(q->port->pipe, q->id, comp, RTE_DIM(comp));
		if (n <= 0)
			break;
		for (i = 0; i < n; i++) {
			struct rte_mbuf **held = &q->held[q->done % q->depth];

			if (unlikely(comp[i].status != 0))
				q->errors++;
			/* A packet sent from its own memory is free once its last frame left. */
			if (*held != NULL) {
				rte_pktmbuf_free(*held);
				*held = NULL;
			}
			q->done++;
		}
	}
}


/* Session lock and queue 0 Tx lock held. */
static int
tbt_send_ctl(struct tbt_port *port, struct tbt_txq *q, uint8_t type)
{
	struct tbt_hello *h;
	uint16_t i;
	int ret;

	if (tbt_tx_room(q) == 0)
		return -EAGAIN;
	h = (struct tbt_hello *)(q->frames + (size_t)(q->posted % q->depth) * TBT_FRAME_SIZE);
	memset(h, 0, sizeof(*h));
	h->hdr.type = type;
	if (type == TBT_T_HELLO &&
			rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_HELLO)
		h->hdr.type |= TBT_F_LOOKING;
	h->magic = rte_cpu_to_le_32(TBT_HELLO_MAGIC);
	h->version = rte_cpu_to_le_16(TBT_HELLO_VERSION);
	h->nb_rx_queues = rte_cpu_to_le_16(port->dev->data->nb_rx_queues);
	h->epoch = rte_cpu_to_le_32(port->epoch);
	h->peer_epoch = rte_cpu_to_le_32(port->peer_epoch);
	h->mtu = rte_cpu_to_le_32(port->dev->data->mtu);
	h->caps = rte_cpu_to_le_32(TBT_CAP_PACK);
	for (i = 0; i < TBT_PIPE_MAX_QUEUES; i++) {
		const struct rte_eth_dev_data *data = port->dev->data;

		if (i < data->nb_tx_queues) {
			const struct tbt_txq *txq = data->tx_queues[i];

			/* this frame is one of them */
			h->sent[i] = rte_cpu_to_le_16((uint16_t)(txq->posted + (txq == q)));
		}
		if (i < data->nb_rx_queues) {
			const struct tbt_rxq *rxq = data->rx_queues[i];

			h->taken[i] = rte_cpu_to_le_16((uint16_t)(rxq->posts - rxq->depth));
		}
	}
	memcpy(h->mac, port->dev->data->mac_addrs, RTE_ETHER_ADDR_LEN);
	ret = tbt_pipe_send(port->pipe, q->id, h, sizeof(*h), q->key, 0);
	if (ret != 0)
		return ret;
	q->posted++;
	port->hello_tx++;
	port->last_hello_tsc = rte_get_tsc_cycles();
	return 0;
}

/* ctl_lock held. Leaves the session, if any, and starts looking for a new one. */
static void
tbt_session_end(struct tbt_port *port, const char *why)
{
	uint32_t epoch;

	if (rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_UP) {
		TBT_LOG(NOTICE, "%s: session ended: %s", port->name, why);
		rte_atomic_store_explicit(&port->lsc_pending, true, rte_memory_order_relaxed);
		/*
		 * Queues that have carried a session do not carry the next:
		 * both ends start again from frame counts of zero, which
		 * fit each other. See tbt_queues_aligned().
		 */
		rte_atomic_store_explicit(&port->renew, true, rte_memory_order_relaxed);
	}
	rte_atomic_store_explicit(&port->state, TBT_HELLO, rte_memory_order_release);
	do {
		epoch = (uint32_t)rte_rand();
	} while (epoch == 0 || epoch == port->epoch);
	port->epoch = epoch;
	port->rx_session = (uint8_t)epoch;
	port->peer_epoch = 0;
}

/* ctl_lock held, state is HELLO, the peer named our session number. */
static void
tbt_session_begin(struct tbt_port *port)
{
	struct tbt_txq *txq = port->dev->data->tx_queues[0];

	/*
	 * The peer may start sending as soon as it reads the hello below,
	 * and our own data must not overtake it on queue 0.
	 */
	rte_spinlock_lock(&txq->lock);
	tbt_tx_reap(txq);
	if (tbt_send_ctl(port, txq, TBT_T_HELLO) != 0) {
		/* No room now; the next hello from the peer tries again. */
		rte_spinlock_unlock(&txq->lock);
		return;
	}
	port->tx_session = (uint8_t)port->peer_epoch;
	port->tx_pack = port->pack != 0 && (port->peer_caps & TBT_CAP_PACK) != 0;
	port->sessions++;
	port->session_tsc = rte_get_tsc_cycles();
	rte_atomic_fetch_add_explicit(&port->session_gen, 1, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&port->state, TBT_UP, rte_memory_order_release);
	rte_spinlock_unlock(&txq->lock);
	rte_atomic_store_explicit(&port->lsc_pending, true, rte_memory_order_relaxed);
	TBT_LOG(NOTICE, "%s: session with " RTE_ETHER_ADDR_PRT_FMT ", %u Rx queues, MTU %u",
		port->name, RTE_ETHER_ADDR_BYTES(&port->peer_mac),
		port->peer_nb_rx_queues, port->peer_mtu);
}

/*
 * The device lets a sender send as long as it has sent fewer frames than its
 * receiver has taken, plus the receive ring. Both count from the making of
 * their own queue, modulo 65536, and neither is told when the other is made
 * anew. A receiver that has taken frames from an earlier queue of the peer
 * thus lets the new one send that many frames too many, which are lost
 * without a trace once the receiver falls behind; and a sender that is far
 * ahead of its receiver has the same effect by wrapping around.
 *
 * So before a session starts, the counts of the hello frame are compared
 * with ours, for every queue and both directions. A sender may be ahead by
 * the few hello frames that were sent while the peer had no queue.
 * What is wrong on our side is put right by making our queues anew;
 * what is wrong on the peer's side, the peer sees in our hello frames.
 *
 * ctl_lock held, state is HELLO, h is the frame being read on queue 0.
 * Returns 1 if the queues fit, 0 if the peer has to act, -1 if we have to.
 */
static int
tbt_queues_aligned(struct tbt_port *port, const struct tbt_hello *h)
{
	const struct rte_eth_dev_data *data = port->dev->data;
	int ret = 1;
	uint16_t i;

	for (i = 0; i < TBT_PIPE_MAX_QUEUES; i++) {
		int16_t ahead;

		if (i < data->nb_rx_queues) {
			const struct tbt_rxq *rxq = data->rx_queues[i];

			/* The frame being read is taken, though not yet given back. */
			ahead = (int16_t)(rte_le_to_cpu_16(h->sent[i]) -
				(uint16_t)(rxq->posts - rxq->depth + (i == 0)));
			if (ahead < 0 || ahead > TBT_ALIGN_SLACK)
				TBT_LOG(DEBUG, "%s: queue %u: peer sent %u, we took %u", port->name, i,
					rte_le_to_cpu_16(h->sent[i]),
					(uint16_t)(rxq->posts - rxq->depth + (i == 0)));
			if (ahead < 0)
				return -1;
			if (ahead > TBT_ALIGN_SLACK)
				ret = 0;
		}
		if (i < data->nb_tx_queues) {
			const struct tbt_txq *txq = data->tx_queues[i];

			ahead = (int16_t)((uint16_t)txq->posted - rte_le_to_cpu_16(h->taken[i]));
			if (ahead < 0 || ahead > TBT_ALIGN_SLACK)
				TBT_LOG(DEBUG, "%s: queue %u: we sent %u, peer took %u", port->name, i,
					(uint16_t)txq->posted, rte_le_to_cpu_16(h->taken[i]));
			if (ahead > TBT_ALIGN_SLACK)
				return -1;
			if (ahead < 0)
				ret = 0;
		}
	}
	return ret;
}

/* A hello or bye frame arrived on queue 0. Rx lock of queue 0 held. */
static void
tbt_rx_ctl(struct tbt_port *port, const uint8_t *frame, uint32_t len)
{
	const struct tbt_hello *h = (const struct tbt_hello *)frame;
	uint32_t epoch, seen;
	int state, aligned;

	if (len < sizeof(*h) || rte_le_to_cpu_32(h->magic) != TBT_HELLO_MAGIC)
		return;
	if (rte_le_to_cpu_16(h->version) != TBT_HELLO_VERSION) {
		TBT_LOG(DEBUG, "%s: peer speaks version %u, this driver %u",
			port->name, rte_le_to_cpu_16(h->version), TBT_HELLO_VERSION);
		return;
	}
	epoch = rte_le_to_cpu_32(h->epoch);
	seen = rte_le_to_cpu_32(h->peer_epoch);
	if (epoch == 0)
		return;

	rte_spinlock_lock(&port->ctl_lock);
	port->hello_rx++;
	state = rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed);
	if ((h->hdr.type & TBT_T_MASK) == TBT_T_BYE) {
		if (state == TBT_UP && epoch == port->peer_epoch)
			tbt_session_end(port, "peer stopped");
		goto out;
	}
	if (state == TBT_UP) {
		if (epoch != port->peer_epoch) {
			tbt_session_end(port, "peer restarted");
		} else if (!(h->hdr.type & TBT_F_LOOKING) ||
				rte_get_tsc_cycles() - port->session_tsc < tbt_ms_to_tsc(1000)) {
			goto out; /* keepalive, or the peer is about to follow us */
		} else {
			/* We are in the session and the peer still is not: start over. */
			tbt_session_end(port, "peer did not join");
		}
	}
	/*
	 * The queues are looked at with the first hello frame of a peer that
	 * is looking too, before anything is sent back: an answer from queues
	 * that do not fit would itself be a frame too many in the peer's.
	 */
	aligned = (h->hdr.type & TBT_F_LOOKING) ? tbt_queues_aligned(port, h) : 0;
	if (aligned < 0) {
		/* Ours are made anew at the next tick, under a new session number. */
		port->realigns++;
		rte_atomic_store_explicit(&port->renew, true, rte_memory_order_relaxed);
		tbt_session_end(port, "");
		goto out;
	}
	port->peer_epoch = epoch;
	port->peer_nb_rx_queues = rte_le_to_cpu_16(h->nb_rx_queues);
	port->peer_mtu = rte_le_to_cpu_32(h->mtu);
	port->peer_caps = rte_le_to_cpu_32(h->caps);
	memcpy(&port->peer_mac, h->mac, RTE_ETHER_ADDR_LEN);
	if (seen == port->epoch && aligned > 0)
		tbt_session_begin(port);
out:
	rte_spinlock_unlock(&port->ctl_lock);
}

/* Where the frame of a receive slot is. */
static inline uint8_t *
tbt_rx_frame(const struct tbt_rxq *q, uint64_t slot)
{
	if (q->zc)
		return (uint8_t *)q->mbufs[slot]->buf_addr + TBT_RX_MBUF_OFF;
	return q->frames + (size_t)slot * TBT_FRAME_SIZE;
}

/* Give the frame of a slot to the pipe. */
static inline int
tbt_rx_post(struct tbt_rxq *q, uint64_t slot)
{
	uint8_t *frame = tbt_rx_frame(q, slot);
	uint32_t key = q->key;

	int ret;

	if (q->zc && unlikely(!tbt_mem_key(q->port, frame, TBT_FRAME_SIZE, &q->mem_hint, &key)))
		return -EFAULT;
	ret = tbt_pipe_post_rx(q->port->pipe, q->id, frame, key, slot);
	if (likely(ret == 0))
		q->posts++;
	return ret;
}

/*
 * Zero-copy: the mbuf the frame arrived in becomes a piece of the packet
 * being put together, and a fresh mbuf takes its slot.
 * off and len: the piece inside the frame.
 */
static int
tbt_rx_attach(struct tbt_rxq *q, uint64_t slot, uint32_t off, uint32_t len)
{
	struct rte_mbuf *fresh = rte_pktmbuf_alloc(q->mp);
	struct rte_mbuf *m = q->mbufs[slot];

	if (unlikely(fresh == NULL)) {
		q->nombuf++;
		q->port->dev->data->rx_mbuf_alloc_failed++;
		return -ENOMEM;
	}
	q->mbufs[slot] = fresh;
	m->data_off = TBT_RX_MBUF_OFF + off;
	m->data_len = len;
	m->pkt_len = len;
	if (q->head == NULL) {
		q->head = m;
	} else {
		q->tail->next = m;
		q->head->nb_segs++;
		q->head->pkt_len += len;
	}
	q->tail = m;
	q->zc_frames++;
	return 0;
}

static void
tbt_rx_abort(struct tbt_rxq *q)
{
	rte_pktmbuf_free(q->head);
	q->head = NULL;
	q->tail = NULL;
	q->skip = true;
}

/* Append a piece of a packet, copying into mbufs of the queue's pool. */
static int
tbt_rx_append(struct tbt_rxq *q, const uint8_t *data, uint32_t len)
{
	struct rte_mbuf *m;
	uint16_t room, n;

	while (len != 0) {
		room = q->tail != NULL ? rte_pktmbuf_tailroom(q->tail) : 0;
		if (room == 0) {
			m = rte_pktmbuf_alloc(q->mp);
			if (unlikely(m == NULL)) {
				q->nombuf++;
				q->port->dev->data->rx_mbuf_alloc_failed++;
				return -ENOMEM;
			}
			if (q->head == NULL) {
				q->head = m;
			} else {
				q->tail->next = m;
				q->head->nb_segs++;
			}
			q->tail = m;
			room = rte_pktmbuf_tailroom(m);
		}
		n = RTE_MIN(len, room);
		memcpy(rte_pktmbuf_mtod_offset(q->tail, uint8_t *, q->tail->data_len), data, n);
		q->tail->data_len += n;
		q->head->pkt_len += n;
		data += n;
		len -= n;
	}
	return 0;
}

/* Session and order of a data frame. False if the frame is not for us. */
static inline bool
tbt_rx_frame_ok(struct tbt_rxq *q, const struct tbt_hdr *hdr)
{
	uint16_t seq;

	if (unlikely(hdr->session != q->port->rx_session)) {
		q->stale++;
		return false;
	}
	seq = rte_le_to_cpu_16(hdr->seq);
	if (unlikely(q->seq_valid && seq != q->next_seq)) {
		/* Frames are missing: the packet in progress cannot be finished. */
		TBT_LOG(DEBUG, "%s: Rx queue %u: frame %u after %u, %" PRIu64 " frames into the session",
			q->port->name, q->id, seq, (uint16_t)(q->next_seq - 1), q->nb_frames - q->session_frames);
		q->errors++;
		tbt_rx_abort(q);
	}
	q->next_seq = seq + 1;
	q->seq_valid = true;
	q->nb_frames++;
	return true;
}

/* A frame that is a piece of one packet. Returns the packet when it is complete. */
static struct rte_mbuf *
tbt_rx_piece(struct tbt_rxq *q, uint64_t slot, const uint8_t *frame, uint32_t len)
{
	const struct tbt_hdr *hdr = (const struct tbt_hdr *)frame;
	bool last = (hdr->type & TBT_F_LAST) != 0;
	int ret;
	struct tbt_port *port = q->port;
	struct rte_mbuf *m;

	if (hdr->type & TBT_F_FIRST) {
		if (unlikely(q->head != NULL)) {
			q->errors++;
			tbt_rx_abort(q);
		}
		q->skip = false;
	} else if (unlikely(q->head == NULL && !q->skip)) {
		q->errors++;
		q->skip = true;
	}
	if (unlikely(q->skip))
		return NULL;

	len -= TBT_HDR_LEN;
	if (unlikely((q->head != NULL ? q->head->pkt_len : 0) + len >
			(uint32_t)port->dev->data->mtu + TBT_ETH_OVERHEAD)) {
		q->oversize++;
		tbt_rx_abort(q);
		return NULL;
	}
	if (q->zc && len != 0)
		ret = tbt_rx_attach(q, slot, TBT_HDR_LEN, len);
	else
		ret = tbt_rx_append(q, frame + TBT_HDR_LEN, len);
	if (unlikely(ret != 0)) {
		tbt_rx_abort(q);
		return NULL;
	}
	if (!last)
		return NULL;
	m = q->head;
	q->head = NULL;
	q->tail = NULL;
	if (unlikely(m == NULL))
		return NULL;
	m->port = port->dev->data->port_id;
	q->pkts++;
	q->bytes += m->pkt_len;
	return m;
}

/*
 * Packets out of a packed frame, from q->frame_off on, as many as fit in pkts.
 * Leaves q->frame_off at 0 when the frame is used up.
 */
static uint16_t
tbt_rx_unpack(struct tbt_rxq *q, uint64_t slot, const uint8_t *frame, uint32_t len,
		struct rte_mbuf **pkts, uint16_t nb_pkts)
{
	struct tbt_port *port = q->port;
	uint32_t max_len = (uint32_t)port->dev->data->mtu + TBT_ETH_OVERHEAD;
	uint32_t off = q->frame_off;
	uint16_t nb_rx = 0;

	while (off < len) {
		rte_le16_t le;
		uint32_t plen;

		if (nb_rx == nb_pkts) {
			q->frame_off = off;
			return nb_rx;
		}
		if (unlikely(len - off < TBT_PACK_HDR_LEN)) {
			q->errors++;
			break;
		}
		memcpy(&le, frame + off, sizeof(le));
		plen = rte_le_to_cpu_16(le);
		off += TBT_PACK_HDR_LEN;
		if (unlikely(plen == 0 || plen > len - off)) {
			q->errors++;
			break;
		}
		if (unlikely(plen > max_len)) {
			q->oversize++;
		} else if (likely((q->zc && off == TBT_HDR_LEN + TBT_PACK_HDR_LEN &&
				plen == len - off ?
				/* the only packet of the frame: it stays where it is */
				tbt_rx_attach(q, slot, off, plen) :
				tbt_rx_append(q, frame + off, plen)) == 0)) {
			struct rte_mbuf *m = q->head;

			m->port = port->dev->data->port_id;
			q->pkts++;
			q->bytes += plen;
			pkts[nb_rx++] = m;
		} else {
			rte_pktmbuf_free(q->head);
		}
		q->head = NULL;
		q->tail = NULL;
		off += plen;
	}
	q->frame_off = 0;
	return nb_rx;
}

/*
 * Rx lock held. Is the first frame taken from the pipe and not yet read one
 * of the session we are about to have? The peer may be in it before we are.
 */
static bool
tbt_rx_pending_current(const struct tbt_rxq *q)
{
	const struct tbt_comp *c = &q->comp[q->comp_i];
	const uint8_t *frame;

	if (q->comp_i == q->comp_n || q->frame_off != 0)
		return false;
	frame = tbt_rx_frame(q, c->cookie);
	return c->status == 0 && c->len >= TBT_HDR_LEN && c->len <= TBT_FRAME_SIZE &&
		(frame[0] & TBT_T_MASK) == TBT_T_DATA && frame[1] == q->port->rx_session;
}

/* Rx lock held. Gives the frames taken from the pipe and not read back to it. */
static void
tbt_rx_flush(struct tbt_rxq *q)
{
	for (; q->comp_i < q->comp_n; q->comp_i++)
		tbt_rx_post(q, q->comp[q->comp_i].cookie);
	q->comp_n = 0;
	q->comp_i = 0;
	q->frame_off = 0;
}

/* Rx lock held, state is UP. Reads packets of the queue, up to nb_pkts. */
static uint16_t
tbt_rx_poll(struct tbt_rxq *q, struct rte_mbuf **pkts, uint16_t nb_pkts)
{
	struct tbt_port *port = q->port;
	uint16_t nb_rx = 0;
	uint32_t gen;
	int n;

	gen = rte_atomic_load_explicit(&port->session_gen, rte_memory_order_relaxed);
	if (unlikely(gen != q->session_gen)) {
		/* New session: nothing of the old one may be continued. */
		q->session_gen = gen;
		q->session_frames = q->nb_frames;
		rte_pktmbuf_free(q->head);
		q->head = NULL;
		q->tail = NULL;
		q->skip = false;
		q->seq_valid = false;
		if (!tbt_rx_pending_current(q))
			tbt_rx_flush(q);
	}

	while (nb_rx < nb_pkts) {
		const struct tbt_comp *c;
		uint8_t *frame;

		if (q->comp_i == q->comp_n) {
			n = tbt_pipe_poll_rx(port->pipe, q->id, q->comp,
					RTE_MIN((uint16_t)(nb_pkts - nb_rx), RTE_DIM(q->comp)));
			if (n <= 0)
				break;
			q->comp_n = n;
			q->comp_i = 0;
			q->last_rx_tsc = rte_get_tsc_cycles();
		}
		c = &q->comp[q->comp_i];
		frame = tbt_rx_frame(q, c->cookie);

		if (q->frame_off != 0) {
			/* Going on in a packed frame that did not fit last time. */
			nb_rx += tbt_rx_unpack(q, c->cookie, frame, c->len, pkts + nb_rx,
					nb_pkts - nb_rx);
		} else if (unlikely(c->status != 0 || c->len < TBT_HDR_LEN || c->len > TBT_FRAME_SIZE)) {
			q->errors++;
		} else if (unlikely((frame[0] & TBT_T_MASK) != TBT_T_DATA)) {
			if (q->id == 0)
				tbt_rx_ctl(port, frame, c->len);
		} else if (tbt_rx_frame_ok(q, (const struct tbt_hdr *)frame)) {
			if (frame[0] & TBT_F_PACKED) {
				if (unlikely(q->head != NULL)) {
					q->errors++;
					tbt_rx_abort(q);
				}
				q->skip = false;
				q->frame_off = TBT_HDR_LEN;
				nb_rx += tbt_rx_unpack(q, c->cookie, frame, c->len, pkts + nb_rx,
						nb_pkts - nb_rx);
			} else {
				struct rte_mbuf *m = tbt_rx_piece(q, c->cookie, frame, c->len);

				if (m != NULL)
					pkts[nb_rx++] = m;
			}
		}
		if (q->frame_off != 0)
			break; /* pkts is full */
		if (unlikely(tbt_rx_post(q, c->cookie) != 0))
			q->errors++;
		q->comp_i++;
	}
	return nb_rx;
}

static uint16_t
tbt_rx_burst(void *queue, struct rte_mbuf **pkts, uint16_t nb_pkts)
{
	struct tbt_rxq *q = queue;
	struct tbt_port *port = q->port;
	uint16_t nb_rx = 0;

	if (rte_atomic_load_explicit(&port->state, rte_memory_order_acquire) != TBT_UP)
		return 0;
	if (!rte_spinlock_trylock(&q->lock))
		return 0;
	q->polls++;
	/* Packets the driver read on its own while nobody polled come first. */
	while (unlikely(q->nb_held != 0) && nb_rx < nb_pkts) {
		pkts[nb_rx++] = q->held[q->held_next++];
		if (--q->nb_held == 0)
			q->held_next = 0;
	}
	if (nb_rx < nb_pkts &&
			rte_atomic_load_explicit(&port->state, rte_memory_order_acquire) == TBT_UP)
		nb_rx += tbt_rx_poll(q, pkts + nb_rx, nb_pkts - nb_rx);
	rte_spinlock_unlock(&q->lock);
	return nb_rx;
}

/* Tx lock held. Sends the packed frame being filled, if any. */
/*
 * Can the packet be sent from its own memory? Every segment must be one
 * frame, ours alone, with room for the frame header in front of the data,
 * in memory the device knows; and the packet must not take more frames
 * that way than copied, as frames are what the cable counts.
 * Returns the number of frames, 0 if not.
 */
static inline uint16_t
tbt_tx_zc_check(struct tbt_txq *q, const struct rte_mbuf *m, uint32_t *keys)
{
	struct tbt_port *port = q->port;
	const struct rte_mbuf *seg;
	uint16_t n = 0;

	if (m->nb_segs != (m->pkt_len + TBT_PAYLOAD_MAX - 1) / TBT_PAYLOAD_MAX)
		return 0;
	for (seg = m; seg != NULL; seg = seg->next, n++) {
		const uint8_t *frame = rte_pktmbuf_mtod(seg, const uint8_t *) - TBT_HDR_LEN;
		uint32_t len = seg->data_len + TBT_HDR_LEN;

		if (!RTE_MBUF_DIRECT(seg) || rte_mbuf_refcnt_read(seg) != 1 ||
				rte_pktmbuf_headroom(seg) < TBT_HDR_LEN ||
				seg->data_len == 0 || seg->data_len > TBT_PAYLOAD_MAX)
			return 0;
		if (tbt_mem_key(port, frame, len, &q->mem_hint, &keys[n]))
			continue;
		if (!tbt_pool_usable(port, seg->pool) ||
				!tbt_mem_key(port, frame, len, &q->mem_hint, &keys[n]))
			return 0;
	}
	return n;
}

static inline void
tbt_tx_close(struct tbt_txq *q, uint8_t **open, uint32_t *open_len, uint32_t open_pkts)
{
	if (*open == NULL)
		return;
	if (likely(tbt_pipe_send(q->port->pipe, q->id, *open, *open_len, q->key, 0) == 0)) {
		q->posted++;
		q->seq++;
		q->nb_frames++;
	} else {
		/* Counted as sent when they were put in; take that back. */
		q->pkts -= open_pkts;
		q->errors += open_pkts;
	}
	*open = NULL;
}

static uint16_t
tbt_tx_burst(void *queue, struct rte_mbuf **pkts, uint16_t nb_pkts)
{
	struct tbt_txq *q = queue;
	struct tbt_port *port = q->port;
	uint8_t *open = NULL;   /* packed frame being filled */
	uint32_t open_len = 0, open_pkts = 0;
	uint32_t keys[TBT_MAX_FRAGS];
	uint16_t nb_tx;
	bool pack;

	rte_spinlock_lock(&q->lock);
	if (unlikely(rte_atomic_load_explicit(&port->state, rte_memory_order_acquire) != TBT_UP ||
			q->id >= port->peer_nb_rx_queues)) {
		/* Nowhere to send to: as on a NIC with the cable out. */
		q->no_session += nb_pkts;
		rte_spinlock_unlock(&q->lock);
		rte_pktmbuf_free_bulk(pkts, nb_pkts);
		return nb_pkts;
	}
	pack = port->tx_pack;

	tbt_tx_reap(q);
	for (nb_tx = 0; nb_tx < nb_pkts; nb_tx++) {
		struct rte_mbuf *m = pkts[nb_tx];
		uint32_t left = m->pkt_len, off = 0;
		uint16_t frags;

		if (unlikely(left == 0 || left > TBT_MAX_PKT_LEN)) {
			q->errors++;
			rte_pktmbuf_free(m);
			continue;
		}

		if (pack && left <= TBT_PACK_MAX) {
			rte_le16_t le = rte_cpu_to_le_16(left);
			const void *src;
			uint8_t *dst;

			if (open != NULL && open_len + TBT_PACK_HDR_LEN + left > TBT_FRAME_SIZE)
				tbt_tx_close(q, &open, &open_len, open_pkts);
			if (open == NULL) {
				struct tbt_hdr *hdr;

				if (tbt_tx_room(q) == 0) {
					tbt_tx_reap(q);
					if (tbt_tx_room(q) == 0)
						break;
				}
				open = q->frames + (size_t)(q->posted % q->depth) * TBT_FRAME_SIZE;
				hdr = (struct tbt_hdr *)open;
				hdr->type = TBT_T_DATA | TBT_F_PACKED;
				hdr->session = port->tx_session;
				hdr->seq = rte_cpu_to_le_16(q->seq);
				open_len = TBT_HDR_LEN;
				open_pkts = 0;
			}
			dst = open + open_len;
			memcpy(dst, &le, sizeof(le));
			dst += TBT_PACK_HDR_LEN;
			src = rte_pktmbuf_read(m, 0, left, dst);
			if (src != dst)
				memcpy(dst, src, left);
			open_len += TBT_PACK_HDR_LEN + left;
			open_pkts++;
			q->pkts++;
			q->bytes += left;
			rte_pktmbuf_free(m);
			continue;
		}

		/* A packet of its own frames; what was packed before it goes first. */
		tbt_tx_close(q, &open, &open_len, open_pkts);

		frags = port->zero_copy != 0 ? tbt_tx_zc_check(q, m, keys) : 0;
		if (frags != 0) {
			struct rte_mbuf *seg = m;
			uint32_t last_slot = 0;
			uint16_t k;

			if (tbt_tx_room(q) < frags) {
				tbt_tx_reap(q);
				if (tbt_tx_room(q) < frags)
					break;
			}
			for (k = 0; k < frags; k++, seg = seg->next) {
				struct tbt_hdr *hdr = (struct tbt_hdr *)
					(rte_pktmbuf_mtod(seg, uint8_t *) - TBT_HDR_LEN);

				hdr->type = TBT_T_DATA | (k == 0 ? TBT_F_FIRST : 0) |
					(k == frags - 1 ? TBT_F_LAST : 0);
				hdr->session = port->tx_session;
				hdr->seq = rte_cpu_to_le_16(q->seq);
				if (unlikely(tbt_pipe_send(port->pipe, q->id, hdr,
						seg->data_len + TBT_HDR_LEN, keys[k], 0) != 0)) {
					q->errors++;
					break;
				}
				last_slot = q->posted % q->depth;
				q->posted++;
				q->seq++;
				q->nb_frames++;
				q->zc_frames++;
			}
			if (likely(k == frags)) {
				q->pkts++;
				q->bytes += left;
			}
			/* The device reads from the packet until its last frame has left. */
			if (k != 0)
				q->held[last_slot] = m;
			else
				rte_pktmbuf_free(m);
			if (unlikely(k != frags)) {
				nb_tx++;
				break;
			}
			continue;
		}

		frags = (left + TBT_PAYLOAD_MAX - 1) / TBT_PAYLOAD_MAX;
		if (tbt_tx_room(q) < frags) {
			tbt_tx_reap(q);
			if (tbt_tx_room(q) < frags)
				break;
		}
		while (left != 0) {
			uint8_t *frame = q->frames + (size_t)(q->posted % q->depth) * TBT_FRAME_SIZE;
			struct tbt_hdr *hdr = (struct tbt_hdr *)frame;
			uint32_t n = RTE_MIN(left, TBT_PAYLOAD_MAX);
			const void *src;

			hdr->type = TBT_T_DATA | (off == 0 ? TBT_F_FIRST : 0) | (n == left ? TBT_F_LAST : 0);
			hdr->session = port->tx_session;
			hdr->seq = rte_cpu_to_le_16(q->seq);
			src = rte_pktmbuf_read(m, off, n, frame + TBT_HDR_LEN);
			if (src != frame + TBT_HDR_LEN)
				memcpy(frame + TBT_HDR_LEN, src, n);
			if (unlikely(tbt_pipe_send(port->pipe, q->id, frame, n + TBT_HDR_LEN, q->key, 0) != 0)) {
				/*
				 * The pipe refused although room was counted.
				 * What was sent of this packet is discarded by
				 * the receiver when the next packet starts.
				 */
				q->errors++;
				break;
			}
			q->posted++;
			q->seq++;
			q->nb_frames++;
			off += n;
			left -= n;
		}
		if (likely(left == 0)) {
			q->pkts++;
			q->bytes += m->pkt_len;
		}
		rte_pktmbuf_free(m);
		if (unlikely(left != 0)) {
			nb_tx++;
			break;
		}
	}
	tbt_tx_close(q, &open, &open_len, open_pkts);
	rte_spinlock_unlock(&q->lock);
	return nb_tx;
}

/* The pipe is stopped: nothing is registered any more, and no mbuf is posted or on its way. */
static void
tbt_mem_forget(struct tbt_port *port)
{
	struct rte_eth_dev_data *data = port->dev->data;
	uint16_t i, slot;

	rte_atomic_store_explicit(&port->nb_mem, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&port->nb_pool, 0, rte_memory_order_relaxed);
	for (i = 0; i < data->nb_rx_queues; i++) {
		struct tbt_rxq *q = data->rx_queues[i];

		if (q->zc)
			rte_pktmbuf_free_bulk(q->mbufs, q->depth);
		q->zc = false;
		q->mem_hint = 0;
	}
	for (i = 0; i < data->nb_tx_queues; i++) {
		struct tbt_txq *q = data->tx_queues[i];

		for (slot = 0; slot < q->depth; slot++) {
			rte_pktmbuf_free(q->held[slot]);
			q->held[slot] = NULL;
		}
		q->mem_hint = 0;
	}
}

/*
 * Frames arrive straight in mbufs if an mbuf holds a whole frame, the
 * device takes the memory of the pool, and the application accepts what
 * comes of it: a packet longer than a frame is then a chain of mbufs.
 */
static bool
tbt_rx_zc_setup(struct tbt_port *port, struct tbt_rxq *q)
{
	struct rte_eth_dev_data *data = port->dev->data;
	uint16_t slot;
	uint32_t key;

	if (port->zero_copy == 0 || RTE_PKTMBUF_HEADROOM < TBT_HDR_LEN ||
			rte_pktmbuf_data_room_size(q->mp) < RTE_PKTMBUF_HEADROOM + TBT_PAYLOAD_MAX)
		return false;
	if ((uint32_t)data->mtu + TBT_ETH_OVERHEAD > TBT_PAYLOAD_MAX &&
			(data->dev_conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_SCATTER) == 0)
		return false;
	if (!tbt_pool_usable(port, q->mp) ||
			rte_pktmbuf_alloc_bulk(q->mp, q->mbufs, q->depth) != 0)
		return false;
	for (slot = 0; slot < q->depth; slot++) {
		if (!tbt_mem_key(port, (uint8_t *)q->mbufs[slot]->buf_addr + TBT_RX_MBUF_OFF,
				TBT_FRAME_SIZE, &q->mem_hint, &key)) {
			/* The data is not in the memory of the pool. */
			rte_pktmbuf_free_bulk(q->mbufs, q->depth);
			return false;
		}
	}
	return true;
}

/* Make the queues of the pipe and hand it the frames. State stays DOWN on failure. */
static int
tbt_bring_up(struct tbt_port *port)
{
	struct rte_eth_dev_data *data = port->dev->data;
	const char *step = "create queues";
	uint16_t i, slot;
	int ret;

	port->speed_mbps = tbt_pipe_speed(port->pipe) / 1000000;
	ret = tbt_pipe_start(port->pipe, port->nb_queues, port->rx_depth, port->tx_depth);
	if (ret != 0) {
		/* Not an error while the cable is simply out. */
		if (ret != -ENETDOWN)
			TBT_LOG(ERR, "%s: cannot %s: %s", port->name, step, rte_strerror(-ret));
		return ret;
	}
	step = "register frame memory";
	for (i = 0; i < data->nb_tx_queues; i++) {
		struct tbt_txq *q = data->tx_queues[i];

		ret = tbt_pipe_mem_register(port->pipe, q->frames, (size_t)q->depth * TBT_FRAME_SIZE,
				&q->mem, &q->key);
		if (ret != 0)
			goto fail;
		q->posted = 0;
		q->done = 0;
		q->tick_done = 0;
		q->stall_ticks = 0;
	}
	for (i = 0; i < data->nb_rx_queues; i++) {
		struct tbt_rxq *q = data->rx_queues[i];

		ret = tbt_pipe_mem_register(port->pipe, q->frames, (size_t)q->depth * TBT_FRAME_SIZE,
				&q->mem, &q->key);
		if (ret != 0)
			goto fail;
		q->zc = tbt_rx_zc_setup(port, q);
		q->posts = 0;
		step = "post receive frames";
		for (slot = 0; slot < q->depth; slot++) {
			ret = tbt_rx_post(q, slot);
			if (ret != 0)
				goto fail;
		}
		q->last_rx_tsc = rte_get_tsc_cycles();
		step = "register frame memory";
	}
	rte_spinlock_lock(&port->ctl_lock);
	tbt_session_end(port, "");
	rte_spinlock_unlock(&port->ctl_lock);
	TBT_LOG(INFO, "%s: link is up, looking for the peer", port->name);
	return 0;

fail:
	TBT_LOG(ERR, "%s: cannot %s: %s", port->name, step, rte_strerror(-ret));
	/* Stopping the pipe releases what was registered. */
	tbt_pipe_stop(port->pipe);
	tbt_mem_forget(port);
	return ret;
}

/* Take the queues of the pipe away from the burst functions and destroy them. */
static void
tbt_tear_down(struct tbt_port *port)
	__rte_no_thread_safety_analysis /* locks taken in loops */
{
	struct rte_eth_dev_data *data = port->dev->data;
	uint16_t i;

	if (rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_DOWN)
		return;
	for (i = 0; i < data->nb_rx_queues; i++)
		rte_spinlock_lock(&((struct tbt_rxq *)data->rx_queues[i])->lock);
	rte_spinlock_lock(&port->ctl_lock);
	for (i = 0; i < data->nb_tx_queues; i++)
		rte_spinlock_lock(&((struct tbt_txq *)data->tx_queues[i])->lock);

	if (rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_UP)
		rte_atomic_store_explicit(&port->lsc_pending, true, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&port->state, TBT_DOWN, rte_memory_order_release);
	rte_atomic_store_explicit(&port->renew, false, rte_memory_order_relaxed);
	port->peer_epoch = 0;

	/* Queues first, then the frame memory they point into: the pipe does both. */
	tbt_pipe_stop(port->pipe);
	tbt_mem_forget(port);
	for (i = 0; i < data->nb_rx_queues; i++) {
		struct tbt_rxq *q = data->rx_queues[i];

		rte_pktmbuf_free(q->head);
		q->head = NULL;
		q->tail = NULL;
		rte_pktmbuf_free_bulk(q->held + q->held_next, q->nb_held);
		q->nb_held = 0;
		q->held_next = 0;
		q->comp_n = 0;
		q->comp_i = 0;
		q->frame_off = 0;
	}

	for (i = data->nb_tx_queues; i-- > 0;)
		rte_spinlock_unlock(&((struct tbt_txq *)data->tx_queues[i])->lock);
	rte_spinlock_unlock(&port->ctl_lock);
	for (i = data->nb_rx_queues; i-- > 0;)
		rte_spinlock_unlock(&((struct tbt_rxq *)data->rx_queues[i])->lock);
}

/* No session: read queue 0 for hello frames and send our own. */
static void
tbt_hello_service(struct tbt_port *port)
{
	struct tbt_rxq *rxq = port->dev->data->rx_queues[0];
	struct tbt_txq *txq = port->dev->data->tx_queues[0];
	struct tbt_comp comp;
	uint16_t budget = rxq->depth;
	uint16_t i;

	/*
	 * What lies in the other queues is of an earlier session, unless the
	 * peer is already in the one to come. The old is taken out, so that it
	 * does not fill the ring and shows in the counts.
	 */
	for (i = 1; i < port->dev->data->nb_rx_queues; i++) {
		struct tbt_rxq *q = port->dev->data->rx_queues[i];
		uint16_t left = q->depth;

		rte_spinlock_lock(&q->lock);
		while (left-- != 0 && !tbt_rx_pending_current(q)) {
			q->stale += q->comp_n - q->comp_i;
			tbt_rx_flush(q);
			if (tbt_pipe_poll_rx(port->pipe, i, q->comp, 1) != 1)
				break;
			/* Kept if it is of the session to come, given back the next time round if not. */
			q->comp_n = 1;
		}
		rte_spinlock_unlock(&q->lock);
	}

	rte_spinlock_lock(&rxq->lock);
	tbt_rx_flush(rxq);
	/* One at a time: data that follows the peer's hello belongs to the application. */
	while (budget-- != 0 &&
			rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_HELLO &&
			tbt_pipe_poll_rx(port->pipe, 0, &comp, 1) == 1) {
		uint8_t *frame = tbt_rx_frame(rxq, comp.cookie);

		if (comp.status == 0 && comp.len >= TBT_HDR_LEN && comp.len <= TBT_FRAME_SIZE &&
				(frame[0] & TBT_T_MASK) != TBT_T_DATA)
			tbt_rx_ctl(port, frame, comp.len);
		else
			rxq->stale++;
		tbt_rx_post(rxq, comp.cookie);
		rxq->last_rx_tsc = rte_get_tsc_cycles();
	}
	rte_spinlock_unlock(&rxq->lock);

	/* Lock order everywhere: Rx queue, session, Tx queue. */
	rte_spinlock_lock(&port->ctl_lock);
	rte_spinlock_lock(&txq->lock);
	/* Nothing more is sent from queues that are about to be made anew. */
	if (rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_HELLO &&
			!rte_atomic_load_explicit(&port->renew, rte_memory_order_relaxed)) {
		tbt_tx_reap(txq);
		if (txq->posted - txq->done < TBT_HELLO_PENDING_MAX)
			tbt_send_ctl(port, txq, TBT_T_HELLO);
	}
	rte_spinlock_unlock(&txq->lock);
	rte_spinlock_unlock(&port->ctl_lock);
}

/* In a session: keepalive, and a watch on the peer. */
static void
tbt_up_service(struct tbt_port *port)
{
	struct rte_eth_dev_data *data = port->dev->data;
	struct tbt_rxq *rxq = data->rx_queues[0];
	struct tbt_txq *txq = data->tx_queues[0];
	const char *lost = NULL;
	uint16_t i;

	/* Times are read with the lock held: the other threads move them forward. */
	rte_spinlock_lock(&port->ctl_lock);
	rte_spinlock_lock(&txq->lock);
	if (rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_UP &&
			rte_get_tsc_cycles() - port->last_hello_tsc >= tbt_ms_to_tsc(TBT_KEEPALIVE_MS)) {
		tbt_tx_reap(txq);
		tbt_send_ctl(port, txq, TBT_T_HELLO);
	}
	rte_spinlock_unlock(&txq->lock);
	rte_spinlock_unlock(&port->ctl_lock);

	if (port->peer_timeout_ms == 0)
		return;

	/*
	 * If the application does not read queue 0, read it here, so that
	 * the peer's hello frames are seen: a restarted peer must be noticed
	 * even by an application that only sends. Packets found on the way
	 * are held for the application, and reading stops when no more fit.
	 */
	rte_spinlock_lock(&rxq->lock);
	if (rxq->polls == port->seen_polls && rxq->nb_held == 0 &&
			rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_UP)
		rxq->nb_held = tbt_rx_poll(rxq, rxq->held, RTE_DIM(rxq->held));
	/* Silence counts only if all that arrived has been read. */
	if (rxq->nb_held == 0 &&
			rte_get_tsc_cycles() - rxq->last_rx_tsc > tbt_ms_to_tsc(port->peer_timeout_ms))
		lost = "peer is silent";
	port->seen_polls = rxq->polls;
	rte_spinlock_unlock(&rxq->lock);

	/* A send queue that holds frames and moves none: the peer takes nothing. */
	for (i = 0; i < data->nb_tx_queues; i++) {
		struct tbt_txq *q = data->tx_queues[i];

		rte_spinlock_lock(&q->lock);
		tbt_tx_reap(q);
		if (q->posted != q->done && q->done == q->tick_done)
			q->stall_ticks++;
		else
			q->stall_ticks = 0;
		q->tick_done = q->done;
		if ((uint64_t)q->stall_ticks * TBT_TICK_US > (uint64_t)port->peer_timeout_ms * 1000)
			lost = "peer takes no frames";
		rte_spinlock_unlock(&q->lock);
	}

	if (lost != NULL) {
		rte_spinlock_lock(&port->ctl_lock);
		if (rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_UP) {
			port->peer_lost++;
			tbt_session_end(port, lost);
		}
		rte_spinlock_unlock(&port->ctl_lock);
	}
}

static void
tbt_link_fill(struct tbt_port *port, struct rte_eth_link *link)
{
	if (rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) != TBT_UP) {
		link->link_status = RTE_ETH_LINK_DOWN;
		link->link_speed = RTE_ETH_SPEED_NUM_NONE;
		return;
	}
	link->link_status = RTE_ETH_LINK_UP;
	/* The speed of the cable, as macOS states it for the port. */
	link->link_speed = port->speed_mbps != 0 ? port->speed_mbps : RTE_ETH_SPEED_NUM_UNKNOWN;
}

static void
tbt_link_report(struct tbt_port *port)
{
	struct rte_eth_dev *dev = port->dev;
	struct rte_eth_link link = {
		.link_duplex = RTE_ETH_LINK_FULL_DUPLEX,
		.link_autoneg = RTE_ETH_LINK_AUTONEG,
	};

	tbt_link_fill(port, &link);
	if (rte_eth_linkstatus_set(dev, &link) == 0 && dev->data->dev_conf.intr_conf.lsc != 0)
		rte_eth_dev_callback_process(dev, RTE_ETH_EVENT_INTR_LSC, NULL);
}

/* Runs every TBT_TICK_US on the alarm thread while the port is started. */
static void
tbt_tick(void *arg)
{
	struct tbt_port *port = arg;
	bool link;
	int state;

	if (!port->started)
		return;
	link = tbt_pipe_link_up(port->pipe);
	state = rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed);
	if (state != TBT_DOWN && !link) {
		TBT_LOG(NOTICE, "%s: link is down", port->name);
		tbt_tear_down(port);
	} else if (state == TBT_HELLO &&
			rte_atomic_exchange_explicit(&port->renew, false, rte_memory_order_relaxed)) {
		tbt_tear_down(port);
	}
	if (link && rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_DOWN)
		tbt_bring_up(port);

	state = rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed);
	if (state == TBT_HELLO)
		tbt_hello_service(port);
	else if (state == TBT_UP)
		tbt_up_service(port);

	if (rte_atomic_exchange_explicit(&port->lsc_pending, false, rte_memory_order_relaxed))
		tbt_link_report(port);
	if (port->started)
		rte_eal_alarm_set(TBT_TICK_US, tbt_tick, port);
}

static int
tbt_dev_configure(struct rte_eth_dev *dev)
{
	struct tbt_port *port = dev->data->dev_private;

	if (dev->data->nb_rx_queues == 0 || dev->data->nb_tx_queues == 0) {
		TBT_LOG(ERR, "%s: needs at least one Rx and one Tx queue", port->name);
		return -EINVAL;
	}
	return 0;
}

static int
tbt_dev_start(struct rte_eth_dev *dev)
{
	struct tbt_port *port = dev->data->dev_private;
	struct rte_eth_dev_data *data = dev->data;
	uint16_t i;

	port->nb_queues = RTE_MAX(data->nb_rx_queues, data->nb_tx_queues);
	port->rx_depth = TBT_MIN_DESC;
	port->tx_depth = TBT_MIN_DESC;
	for (i = 0; i < data->nb_rx_queues; i++) {
		struct tbt_rxq *q = data->rx_queues[i];

		if (q == NULL) {
			TBT_LOG(ERR, "%s: Rx queue %u is not set up", port->name, i);
			return -EINVAL;
		}
		port->rx_depth = RTE_MAX(port->rx_depth, q->depth);
		data->rx_queue_state[i] = RTE_ETH_QUEUE_STATE_STARTED;
	}
	for (i = 0; i < data->nb_tx_queues; i++) {
		struct tbt_txq *q = data->tx_queues[i];

		if (q == NULL) {
			TBT_LOG(ERR, "%s: Tx queue %u is not set up", port->name, i);
			return -EINVAL;
		}
		port->tx_depth = RTE_MAX(port->tx_depth, q->depth);
		data->tx_queue_state[i] = RTE_ETH_QUEUE_STATE_STARTED;
	}
	/* A packet larger than an mbuf of the pool arrives as a chain. */
	data->scattered_rx = 0;
	for (i = 0; i < data->nb_rx_queues; i++) {
		struct tbt_rxq *q = data->rx_queues[i];

		if ((uint32_t)data->mtu + TBT_ETH_OVERHEAD >
				(uint32_t)rte_pktmbuf_data_room_size(q->mp) - RTE_PKTMBUF_HEADROOM)
			data->scattered_rx = 1;
	}
	/* With frames arriving in mbufs, a packet longer than a frame is a chain as well. */
	if (port->zero_copy != 0 && (uint32_t)data->mtu + TBT_ETH_OVERHEAD > TBT_PAYLOAD_MAX &&
			(data->dev_conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_SCATTER) != 0)
		data->scattered_rx = 1;

	port->started = true;
	tbt_tick(port);
	return 0;
}

static int
tbt_dev_stop(struct rte_eth_dev *dev)
{
	struct tbt_port *port = dev->data->dev_private;
	struct rte_eth_dev_data *data = dev->data;
	uint16_t i;

	if (!port->started)
		return 0;
	port->started = false;
	rte_eal_alarm_cancel(tbt_tick, port);

	if (port->bye != 0 &&
			rte_atomic_load_explicit(&port->state, rte_memory_order_relaxed) == TBT_UP) {
		struct tbt_txq *txq = data->tx_queues[0];
		uint64_t end = rte_get_tsc_cycles() + tbt_ms_to_tsc(20);

		/* Tell the peer, and give the frame a moment to leave. */
		rte_spinlock_lock(&port->ctl_lock);
		rte_spinlock_lock(&txq->lock);
		tbt_tx_reap(txq);
		tbt_send_ctl(port, txq, TBT_T_BYE);
		while (txq->posted != txq->done && rte_get_tsc_cycles() < end)
			tbt_tx_reap(txq);
		rte_spinlock_unlock(&txq->lock);
		rte_spinlock_unlock(&port->ctl_lock);
	}
	tbt_tear_down(port);
	rte_atomic_store_explicit(&port->lsc_pending, false, rte_memory_order_relaxed);
	tbt_link_report(port);

	for (i = 0; i < data->nb_rx_queues; i++)
		data->rx_queue_state[i] = RTE_ETH_QUEUE_STATE_STOPPED;
	for (i = 0; i < data->nb_tx_queues; i++)
		data->tx_queue_state[i] = RTE_ETH_QUEUE_STATE_STOPPED;
	return 0;
}

/*
 * Frames of the copy path. Not from the DPDK heap: the device registers
 * only memory below 1 TiB, starting on a page boundary, and the heap
 * lies higher by default.
 */
static uint8_t *
tbt_frames_alloc(uint16_t nb)
{
	void *p = mmap(NULL, (size_t)nb * TBT_FRAME_SIZE, PROT_READ | PROT_WRITE,
			MAP_ANON | MAP_PRIVATE, -1, 0);

	return p == MAP_FAILED ? NULL : p;
}

static void
tbt_frames_free(uint8_t *frames, uint16_t nb)
{
	if (frames != NULL)
		munmap(frames, (size_t)nb * TBT_FRAME_SIZE);
}

static void
tbt_rx_queue_release(struct rte_eth_dev *dev, uint16_t qid)
{
	struct tbt_rxq *q = dev->data->rx_queues[qid];

	if (q == NULL)
		return;
	tbt_frames_free(q->frames, q->depth);
	rte_free(q->mbufs);
	rte_free(q);
	dev->data->rx_queues[qid] = NULL;
}

static void
tbt_tx_queue_release(struct rte_eth_dev *dev, uint16_t qid)
{
	struct tbt_txq *q = dev->data->tx_queues[qid];

	if (q == NULL)
		return;
	tbt_frames_free(q->frames, q->depth);
	rte_free(q->held);
	rte_free(q);
	dev->data->tx_queues[qid] = NULL;
}

static int
tbt_rx_queue_setup(struct rte_eth_dev *dev, uint16_t qid, uint16_t nb_desc, unsigned int socket,
		const struct rte_eth_rxconf *conf __rte_unused, struct rte_mempool *mp)
{
	struct tbt_port *port = dev->data->dev_private;
	struct tbt_rxq *q;

	q = rte_zmalloc_socket("tbt_rxq", sizeof(*q), RTE_CACHE_LINE_SIZE, socket);
	if (q == NULL)
		return -ENOMEM;
	q->frames = tbt_frames_alloc(nb_desc);
	q->mbufs = rte_zmalloc_socket("tbt_rx_mbufs", nb_desc * sizeof(*q->mbufs), 0, socket);
	if (q->frames == NULL || q->mbufs == NULL) {
		if (q->frames != NULL)
			tbt_frames_free(q->frames, nb_desc);
		rte_free(q->mbufs);
		rte_free(q);
		return -ENOMEM;
	}
	rte_spinlock_init(&q->lock);
	q->port = port;
	q->mp = mp;
	q->id = qid;
	q->depth = nb_desc;
	dev->data->rx_queues[qid] = q;
	return 0;
}

static int
tbt_tx_queue_setup(struct rte_eth_dev *dev, uint16_t qid, uint16_t nb_desc, unsigned int socket,
		const struct rte_eth_txconf *conf __rte_unused)
{
	struct tbt_port *port = dev->data->dev_private;
	struct tbt_txq *q;

	q = rte_zmalloc_socket("tbt_txq", sizeof(*q), RTE_CACHE_LINE_SIZE, socket);
	if (q == NULL)
		return -ENOMEM;
	q->frames = tbt_frames_alloc(nb_desc);
	q->held = rte_zmalloc_socket("tbt_tx_held", nb_desc * sizeof(*q->held), 0, socket);
	if (q->frames == NULL || q->held == NULL) {
		if (q->frames != NULL)
			tbt_frames_free(q->frames, nb_desc);
		rte_free(q->held);
		rte_free(q);
		return -ENOMEM;
	}
	rte_spinlock_init(&q->lock);
	q->port = port;
	q->id = qid;
	q->depth = nb_desc;
	dev->data->tx_queues[qid] = q;
	return 0;
}

static int
tbt_dev_info_get(struct rte_eth_dev *dev, struct rte_eth_dev_info *info)
{
	struct tbt_port *port = dev->data->dev_private;
	struct rte_eth_desc_lim lim = {
		.nb_max = port->info.max_depth,
		.nb_min = TBT_MIN_DESC,
		.nb_align = 1,
		.nb_seg_max = UINT16_MAX,
		.nb_mtu_seg_max = UINT16_MAX,
	};

	info->max_mac_addrs = 1;
	info->max_rx_queues = port->info.max_queues;
	info->max_tx_queues = port->info.max_queues;
	info->min_rx_bufsize = 64;
	info->max_rx_pktlen = TBT_MAX_PKT_LEN;
	info->min_mtu = RTE_ETHER_MIN_MTU;
	info->max_mtu = TBT_MAX_MTU;
	info->rx_offload_capa = RTE_ETH_RX_OFFLOAD_SCATTER;
	info->tx_offload_capa = RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
	info->rx_desc_lim = lim;
	info->tx_desc_lim = lim;
	info->default_rxportconf.ring_size = RTE_MIN(TBT_DEF_DESC, port->info.max_depth);
	info->default_txportconf.ring_size = RTE_MIN(TBT_DEF_DESC, port->info.max_depth);
	info->default_rxportconf.nb_queues = 1;
	info->default_txportconf.nb_queues = 1;
	info->default_rxportconf.burst_size = TBT_RX_BURST_MAX;
	info->default_txportconf.burst_size = TBT_RX_BURST_MAX;
	return 0;
}

static int
tbt_link_update(struct rte_eth_dev *dev, int wait __rte_unused)
{
	struct tbt_port *port = dev->data->dev_private;
	struct rte_eth_link link = {
		.link_duplex = RTE_ETH_LINK_FULL_DUPLEX,
		.link_autoneg = RTE_ETH_LINK_AUTONEG,
	};

	tbt_link_fill(port, &link);
	return rte_eth_linkstatus_set(dev, &link);
}

static int
tbt_mtu_set(struct rte_eth_dev *dev, uint16_t mtu)
{
	struct rte_eth_dev_data *data = dev->data;
	uint16_t i;

	for (i = 0; data->dev_started && i < data->nb_rx_queues; i++) {
		const struct tbt_rxq *q = data->rx_queues[i];

		/* Frames arrive in mbufs, and the application did not ask for chains. */
		if (q->zc && (uint32_t)mtu + TBT_ETH_OVERHEAD > TBT_PAYLOAD_MAX &&
				(data->dev_conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_SCATTER) == 0) {
			TBT_LOG(ERR, "%s: MTU %u needs the scatter offload, or the port stopped",
				((struct tbt_port *)data->dev_private)->name, mtu);
			return -EBUSY;
		}
	}
	/* Any size the device allows fits: Rx always can chain mbufs. */
	for (i = 0; data->dev_started && i < data->nb_rx_queues; i++) {
		struct tbt_rxq *q = data->rx_queues[i];

		if ((uint32_t)mtu + TBT_ETH_OVERHEAD >
				(uint32_t)rte_pktmbuf_data_room_size(q->mp) - RTE_PKTMBUF_HEADROOM)
			data->scattered_rx = 1;
	}
	return 0;
}

static int
tbt_promiscuous(struct rte_eth_dev *dev __rte_unused)
{
	/* Two ends and no filter: everything sent arrives. */
	return 0;
}

static int
tbt_mac_addr_set(struct rte_eth_dev *dev __rte_unused, struct rte_ether_addr *addr __rte_unused)
{
	return 0;
}

static int
tbt_stats_get(struct rte_eth_dev *dev, struct rte_eth_stats *stats, struct eth_queue_stats *qstats)
{
	struct rte_eth_dev_data *data = dev->data;
	uint16_t i;

	for (i = 0; i < data->nb_rx_queues; i++) {
		const struct tbt_rxq *q = data->rx_queues[i];

		if (q == NULL)
			continue;
		stats->ipackets += q->pkts;
		stats->ibytes += q->bytes;
		stats->ierrors += q->errors + q->oversize;
		stats->rx_nombuf += q->nombuf;
		if (qstats != NULL) {
			qstats[i].q_ipackets = q->pkts;
			qstats[i].q_ibytes = q->bytes;
		}
	}
	for (i = 0; i < data->nb_tx_queues; i++) {
		const struct tbt_txq *q = data->tx_queues[i];

		if (q == NULL)
			continue;
		stats->opackets += q->pkts;
		stats->obytes += q->bytes;
		stats->oerrors += q->errors + q->no_session;
		if (qstats != NULL) {
			qstats[i].q_opackets = q->pkts;
			qstats[i].q_obytes = q->bytes;
		}
	}
	return 0;
}

static int
tbt_stats_reset(struct rte_eth_dev *dev)
{
	struct tbt_port *port = dev->data->dev_private;
	struct rte_eth_dev_data *data = dev->data;
	uint16_t i;

	for (i = 0; i < data->nb_rx_queues; i++) {
		struct tbt_rxq *q = data->rx_queues[i];

		if (q == NULL)
			continue;
		q->pkts = q->bytes = q->errors = q->stale = q->oversize = q->nombuf = q->nb_frames = 0;
		q->zc_frames = 0;
	}
	for (i = 0; i < data->nb_tx_queues; i++) {
		struct tbt_txq *q = data->tx_queues[i];

		if (q == NULL)
			continue;
		q->pkts = q->bytes = q->errors = q->no_session = q->nb_frames = 0;
		q->zc_frames = 0;
	}
	port->sessions = port->peer_lost = port->hello_rx = port->hello_tx = 0;
	port->realigns = 0;
	return 0;
}

static const char * const tbt_xstat_names[] = {
	"rx_frame_errors",
	"rx_stale_frames",
	"rx_oversize_packets",
	"tx_no_session_packets",
	"sessions",
	"peer_lost",
	"hello_rx",
	"hello_tx",
	"rx_frames",
	"tx_frames",
	"rx_zero_copy_frames",
	"tx_zero_copy_frames",
	"queue_realigns",
};

static int
tbt_xstats_get_names(struct rte_eth_dev *dev __rte_unused, struct rte_eth_xstat_name *names,
		unsigned int size)
{
	unsigned int i;

	if (names != NULL)
		for (i = 0; i < size && i < RTE_DIM(tbt_xstat_names); i++)
			strlcpy(names[i].name, tbt_xstat_names[i], sizeof(names[i].name));
	return RTE_DIM(tbt_xstat_names);
}

static int
tbt_xstats_get(struct rte_eth_dev *dev, struct rte_eth_xstat *xstats, unsigned int n)
{
	struct tbt_port *port = dev->data->dev_private;
	struct rte_eth_dev_data *data = dev->data;
	uint64_t v[RTE_DIM(tbt_xstat_names)] = { 0 };
	unsigned int i;

	if (n < RTE_DIM(v))
		return RTE_DIM(v);
	for (i = 0; i < data->nb_rx_queues; i++) {
		const struct tbt_rxq *q = data->rx_queues[i];

		if (q == NULL)
			continue;
		v[0] += q->errors;
		v[1] += q->stale;
		v[2] += q->oversize;
		v[8] += q->nb_frames;
		v[10] += q->zc_frames;
	}
	for (i = 0; i < data->nb_tx_queues; i++) {
		const struct tbt_txq *q = data->tx_queues[i];

		if (q == NULL)
			continue;
		v[3] += q->no_session;
		v[9] += q->nb_frames;
		v[11] += q->zc_frames;
	}
	v[4] = port->sessions;
	v[5] = port->peer_lost;
	v[6] = port->hello_rx;
	v[7] = port->hello_tx;
	v[12] = port->realigns;
	for (i = 0; i < RTE_DIM(v); i++) {
		xstats[i].id = i;
		xstats[i].value = v[i];
	}
	return RTE_DIM(v);
}

static int
tbt_dev_close(struct rte_eth_dev *dev)
{
	struct tbt_port *port = dev->data->dev_private;
	uint16_t i;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;
	tbt_dev_stop(dev);
	for (i = 0; i < dev->data->nb_rx_queues; i++)
		tbt_rx_queue_release(dev, i);
	for (i = 0; i < dev->data->nb_tx_queues; i++)
		tbt_tx_queue_release(dev, i);
	tbt_pipe_close(port->pipe);
	port->pipe = NULL;
	return 0;
}

static const struct eth_dev_ops tbt_ops = {
	.dev_configure = tbt_dev_configure,
	.dev_start = tbt_dev_start,
	.dev_stop = tbt_dev_stop,
	.dev_close = tbt_dev_close,
	.dev_infos_get = tbt_dev_info_get,
	.rx_queue_setup = tbt_rx_queue_setup,
	.tx_queue_setup = tbt_tx_queue_setup,
	.rx_queue_release = tbt_rx_queue_release,
	.tx_queue_release = tbt_tx_queue_release,
	.link_update = tbt_link_update,
	.mtu_set = tbt_mtu_set,
	.mac_addr_set = tbt_mac_addr_set,
	.promiscuous_enable = tbt_promiscuous,
	.promiscuous_disable = tbt_promiscuous,
	.allmulticast_enable = tbt_promiscuous,
	.allmulticast_disable = tbt_promiscuous,
	.stats_get = tbt_stats_get,
	.stats_reset = tbt_stats_reset,
	.xstats_get = tbt_xstats_get,
	.xstats_get_names = tbt_xstats_get_names,
	.xstats_reset = tbt_stats_reset,
};

static int
tbt_arg_str(const char *key __rte_unused, const char *value, void *opaque)
{
	*(const char **)opaque = value;
	return 0;
}

static int
tbt_arg_u32(const char *key, const char *value, void *opaque)
{
	char *end;
	unsigned long v;

	errno = 0;
	v = strtoul(value, &end, 0);
	if (errno != 0 || *end != '\0' || end == value || v > UINT32_MAX) {
		TBT_LOG(ERR, "bad value for %s: %s", key, value);
		return -EINVAL;
	}
	*(uint32_t *)opaque = v;
	return 0;
}

static int
tbt_probe(struct rte_vdev_device *vdev)
{
	const char *name = rte_vdev_device_name(vdev);
	const char *dev_arg = NULL;
	uint32_t peer_timeout = TBT_DEF_PEER_TIMEOUT_MS;
	uint32_t pack = 1;
	uint32_t zero_copy = 1;
	uint32_t bye = 1;
	struct rte_kvargs *kvlist = NULL;
	struct rte_eth_dev *dev;
	struct tbt_port *port;
	struct rte_ether_addr *mac;
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		TBT_LOG(ERR, "%s: secondary processes are not supported", name);
		return -ENOTSUP;
	}
	kvlist = rte_kvargs_parse(rte_vdev_device_args(vdev), tbt_valid_args);
	if (kvlist == NULL)
		return -EINVAL;
	ret = rte_kvargs_process(kvlist, TBT_ARG_DEV, tbt_arg_str, &dev_arg);
	if (ret == 0)
		ret = rte_kvargs_process(kvlist, TBT_ARG_PEER_TIMEOUT, tbt_arg_u32, &peer_timeout);
	if (ret == 0)
		ret = rte_kvargs_process(kvlist, TBT_ARG_PACK, tbt_arg_u32, &pack);
	if (ret == 0)
		ret = rte_kvargs_process(kvlist, TBT_ARG_ZERO_COPY, tbt_arg_u32, &zero_copy);
	if (ret == 0)
		ret = rte_kvargs_process(kvlist, TBT_ARG_BYE, tbt_arg_u32, &bye);
	if (ret != 0)
		goto out;
	if (dev_arg == NULL) {
		TBT_LOG(ERR, "%s: which port? Give " TBT_ARG_DEV "=rdma_enN", name);
		ret = -EINVAL;
		goto out;
	}

	dev = rte_eth_vdev_allocate(vdev, sizeof(*port));
	if (dev == NULL) {
		ret = -ENOMEM;
		goto out;
	}
	port = dev->data->dev_private;
	port->dev = dev;
	port->peer_timeout_ms = peer_timeout;
	port->pack = pack;
	port->zero_copy = zero_copy;
	port->bye = bye;
	rte_spinlock_init(&port->mem_lock);
	rte_spinlock_init(&port->ctl_lock);
	/* "en6" is taken as "rdma_en6". */
	snprintf(port->name, sizeof(port->name), "%s%s",
		strncmp(dev_arg, "rdma_", 5) == 0 ||
		strncmp(dev_arg, TBT_PIPE_LOOP_PREFIX, sizeof(TBT_PIPE_LOOP_PREFIX) - 1) == 0 ?
		"" : "rdma_", dev_arg);

	ret = tbt_pipe_open(port->name, &port->pipe, &port->info);
	if (ret != 0)
		goto release;

	mac = rte_zmalloc("tbt_mac", sizeof(*mac), 0);
	if (mac == NULL) {
		ret = -ENOMEM;
		goto close;
	}
	if (tbt_pipe_mac(port->pipe, mac->addr_bytes) != 0)
		rte_eth_random_addr(mac->addr_bytes);
	dev->data->mac_addrs = mac;
	dev->data->promiscuous = 1;
	dev->data->all_multicast = 1;
	dev->data->dev_flags |= RTE_ETH_DEV_INTR_LSC | RTE_ETH_DEV_AUTOFILL_QUEUE_XSTATS;
	dev->dev_ops = &tbt_ops;
	dev->rx_pkt_burst = tbt_rx_burst;
	dev->tx_pkt_burst = tbt_tx_burst;
	rte_eth_dev_probing_finish(dev);
	TBT_LOG(INFO, "%s: port %u on %s, up to %u queues", name, dev->data->port_id,
		port->name, port->info.max_queues);
	rte_kvargs_free(kvlist);
	return 0;

close:
	tbt_pipe_close(port->pipe);
release:
	rte_eth_dev_release_port(dev);
out:
	rte_kvargs_free(kvlist);
	return ret;
}

static int
tbt_remove(struct rte_vdev_device *vdev)
{
	struct rte_eth_dev *dev = rte_eth_dev_allocated(rte_vdev_device_name(vdev));

	if (dev == NULL)
		return 0;
	tbt_dev_close(dev);
	rte_eth_dev_release_port(dev);
	return 0;
}

static struct rte_vdev_driver tbt_drv = {
	.probe = tbt_probe,
	.remove = tbt_remove,
};

RTE_PMD_REGISTER_VDEV(net_thunderbolt, tbt_drv);
RTE_PMD_REGISTER_PARAM_STRING(net_thunderbolt,
	TBT_ARG_DEV "=<rdma_enN> "
	TBT_ARG_PEER_TIMEOUT "=<ms> "
	TBT_ARG_PACK "=<0|1> "
	TBT_ARG_ZERO_COPY "=<0|1> "
	TBT_ARG_BYE "=<0|1>");
