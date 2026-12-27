/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

/*
 * Tests of the Thunderbolt driver without a cable: two ports of this
 * process are joined by the driver's loop pipe (dev=loop_<name>), which
 * counts frames as the Thunderbolt RDMA device does.
 */

#include <stdio.h>
#include <string.h>

#include <rte_bus_vdev.h>
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_thread.h>

#include "test.h"

#define PORT_A "net_thunderbolt_ta"
#define PORT_B "net_thunderbolt_tb"
#define LOOP_DEV "dev=loop_ut"
#define NB_DESC 256
#define BURST 32
#define HDR 8 /* sequence number and length at the start of every test packet */
#define MIN_LEN 14
#define MAX_LEN 65000
/* an mbuf that holds a whole frame, and one that does not */
#define BIG_ROOM (RTE_PKTMBUF_HEADROOM + 4092)
#define SMALL_ROOM RTE_MBUF_DEFAULT_BUF_SIZE

static struct rte_mempool *big_pool;
static struct rte_mempool *small_pool;
static uint16_t pa, pb;

static uint64_t
xstat(uint16_t port, const char *name)
{
	struct rte_eth_xstat_name names[128];
	struct rte_eth_xstat vals[128];
	int i, n = rte_eth_xstats_get(port, vals, RTE_DIM(vals));

	if (n <= 0 || n > (int)RTE_DIM(vals) ||
			rte_eth_xstats_get_names(port, names, RTE_DIM(names)) != n)
		return UINT64_MAX;
	for (i = 0; i < n; i++)
		if (strcmp(names[vals[i].id].name, name) == 0)
			return vals[i].value;
	return UINT64_MAX;
}

static int
wait_link(uint16_t port, int up, unsigned int ms)
{
	struct rte_eth_link link;
	unsigned int t;

	for (t = 0; t <= ms; t += 5) {
		if (rte_eth_link_get_nowait(port, &link) == 0 && link.link_status == up)
			return 0;
		rte_delay_ms(5);
	}
	return -1;
}

static int
port_setup(const char *name, const char *args, uint16_t nq, uint32_t mtu,
		struct rte_mempool *mp, uint16_t *port)
{
	struct rte_eth_conf conf;
	uint16_t q;

	memset(&conf, 0, sizeof(conf));
	conf.rxmode.mtu = mtu;
	conf.rxmode.offloads = RTE_ETH_RX_OFFLOAD_SCATTER;
	conf.txmode.offloads = RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
	TEST_ASSERT_SUCCESS(rte_vdev_init(name, args), "cannot create %s (%s)", name, args);
	TEST_ASSERT_SUCCESS(rte_eth_dev_get_port_by_name(name, port), "no port for %s", name);
	TEST_ASSERT_SUCCESS(rte_eth_dev_configure(*port, nq, nq, &conf), "configure %s", name);
	for (q = 0; q < nq; q++) {
		TEST_ASSERT_SUCCESS(rte_eth_rx_queue_setup(*port, q, NB_DESC, SOCKET_ID_ANY, NULL, mp),
			"Rx queue %u of %s", q, name);
		TEST_ASSERT_SUCCESS(rte_eth_tx_queue_setup(*port, q, NB_DESC, SOCKET_ID_ANY, NULL),
			"Tx queue %u of %s", q, name);
	}
	return 0;
}

static void
pair_destroy(void)
{
	rte_vdev_uninit(PORT_A);
	rte_vdev_uninit(PORT_B);
}

/* Two started ports with a session between them. args begin with a comma, or are empty. */
static int
pair_create(const char *args_a, const char *args_b, uint16_t nq, uint32_t mtu_a, uint32_t mtu_b,
		struct rte_mempool *mp)
{
	char a[128], b[128];

	snprintf(a, sizeof(a), LOOP_DEV "%s", args_a);
	snprintf(b, sizeof(b), LOOP_DEV "%s", args_b);
	if (port_setup(PORT_A, a, nq, mtu_a, mp, &pa) != 0 ||
			port_setup(PORT_B, b, nq, mtu_b, mp, &pb) != 0)
		return -1;
	TEST_ASSERT_SUCCESS(rte_eth_dev_start(pa), "start A");
	TEST_ASSERT_SUCCESS(rte_eth_dev_start(pb), "start B");
	TEST_ASSERT_SUCCESS(wait_link(pa, 1, 3000), "no session on A");
	TEST_ASSERT_SUCCESS(wait_link(pb, 1, 3000), "no session on B");
	return 0;
}

static inline uint8_t
pattern(uint32_t seq, uint32_t off)
{
	return (uint8_t)(seq * 31 + off * 7 + (off >> 8));
}

/* A packet of len bytes in segments of at most seg bytes (0: as much as an mbuf takes). */
static struct rte_mbuf *
pkt_make(struct rte_mempool *mp, uint32_t seq, uint32_t len, uint32_t seg)
{
	struct rte_mbuf *head = NULL, *tail = NULL, *m;
	uint32_t off = 0, n, i;
	uint8_t *d;

	while (off < len) {
		m = rte_pktmbuf_alloc(mp);
		if (m == NULL) {
			rte_pktmbuf_free(head);
			return NULL;
		}
		n = RTE_MIN(len - off, (uint32_t)rte_pktmbuf_tailroom(m));
		if (seg != 0)
			n = RTE_MIN(n, seg);
		d = (uint8_t *)rte_pktmbuf_append(m, n);
		for (i = 0; i < n; i++)
			d[i] = pattern(seq, off + i);
		if (head == NULL) {
			head = m;
		} else {
			tail->next = m;
			head->nb_segs++;
			head->pkt_len += n;
		}
		tail = m;
		off += n;
	}
	d = rte_pktmbuf_mtod(head, uint8_t *);
	memcpy(d, &seq, 4);
	memcpy(d + 4, &len, 4);
	return head;
}

/* 0 if the packet is the one pkt_make() made for seq. */
static int
pkt_check(struct rte_mbuf *m, uint32_t seq)
{
	uint8_t scratch[MAX_LEN];
	uint32_t len = m->pkt_len, got_seq, got_len, i;
	const uint8_t *d;

	if (len < HDR || len > MAX_LEN)
		return -1;
	d = rte_pktmbuf_read(m, 0, len, scratch);
	memcpy(&got_seq, d, 4);
	memcpy(&got_len, d + 4, 4);
	if (got_seq != seq || got_len != len)
		return -1;
	for (i = HDR; i < len; i++)
		if (d[i] != pattern(seq, i))
			return -1;
	return 0;
}

struct xfer {
	uint16_t tx_port, rx_port, queue;
	uint32_t count;
	const uint32_t *lens;   /* lengths in turn, nb_lens of them */
	uint32_t nb_lens;
	uint32_t seg;           /* Tx segment size, 0: mbuf size */
	uint16_t rx_burst;      /* small: the receiver is slower than the sender */
	struct rte_mempool *mp;
};

/*
 * Send count packets one way and take them out at the other end.
 * Every packet must arrive, whole and in order. Returns 0 if so.
 */
static int
xfer_run(const struct xfer *x)
{
	struct rte_mbuf *tx[BURST], *rx[BURST];
	uint32_t made = 0, sent = 0, rcvd = 0;
	uint16_t held = 0, n, i;
	uint64_t end = rte_get_tsc_cycles() + 20 * rte_get_tsc_hz();
	int ret = 0;

	while (rcvd < x->count && ret == 0) {
		while (held < BURST && made < x->count) {
			tx[held] = pkt_make(x->mp, made, x->lens[made % x->nb_lens], x->seg);
			if (tx[held] == NULL)
				break;
			held++;
			made++;
		}
		n = rte_eth_tx_burst(x->tx_port, x->queue, tx, held);
		sent += n;
		held -= n;
		memmove(tx, tx + n, held * sizeof(tx[0]));

		n = rte_eth_rx_burst(x->rx_port, x->queue, rx, RTE_MIN(x->rx_burst, BURST));
		for (i = 0; i < n; i++) {
			if (ret == 0 && (rx[i]->pkt_len != x->lens[rcvd % x->nb_lens] ||
					pkt_check(rx[i], rcvd) != 0)) {
				printf("packet %u (%u bytes sent) arrived wrong, %u bytes in %u segments\n",
					rcvd, x->lens[rcvd % x->nb_lens], rx[i]->pkt_len, rx[i]->nb_segs);
				ret = -1;
			}
			rcvd++;
			rte_pktmbuf_free(rx[i]);
		}
		if (rte_get_tsc_cycles() > end) {
			printf("timeout: made %u, sent %u, received %u of %u\n", made, sent, rcvd, x->count);
			ret = -1;
		}
	}
	rte_pktmbuf_free_bulk(tx, held);
	return ret;
}

static const uint32_t edge_lens[] = {
	/* around what is packed, one frame, two frames, and the largest */
	MIN_LEN, 60, 61, 1500, 2043, 2044, 2045, 2046, 4070, 4088, 4091, 4092, 4093, 4094,
	8183, 8184, 8185, 9000, 12276, 12277, 30000, 64999, MAX_LEN, 64, 64, 64, 64, 1500, 1500,
};
static const uint32_t frame_len[] = { 4000 };
static const uint32_t small_len[] = { 64 };

static int
sizes_both_ways(struct rte_mempool *mp, uint32_t seg)
{
	struct xfer x = { .queue = 0, .count = 20 * RTE_DIM(edge_lens), .lens = edge_lens,
		.nb_lens = RTE_DIM(edge_lens), .seg = seg, .rx_burst = BURST, .mp = mp };

	x.tx_port = pa;
	x.rx_port = pb;
	TEST_ASSERT_SUCCESS(xfer_run(&x), "A to B");
	x.tx_port = pb;
	x.rx_port = pa;
	TEST_ASSERT_SUCCESS(xfer_run(&x), "B to A");
	TEST_ASSERT_EQUAL(xstat(pa, "rx_frame_errors"), 0, "frame errors on A");
	TEST_ASSERT_EQUAL(xstat(pb, "rx_frame_errors"), 0, "frame errors on B");
	return 0;
}

static int
test_link(void)
{
	struct rte_ether_addr mac_a, mac_b;
	struct rte_eth_dev_info info;
	struct rte_eth_link link;

	TEST_ASSERT_SUCCESS(pair_create("", "", 1, 1500, 1500, big_pool), "pair");
	TEST_ASSERT_SUCCESS(rte_eth_link_get_nowait(pa, &link), "link get");
	TEST_ASSERT_EQUAL(link.link_speed, RTE_ETH_SPEED_NUM_80G, "speed %u", link.link_speed);
	TEST_ASSERT_SUCCESS(rte_eth_dev_info_get(pa, &info), "info");
	TEST_ASSERT_EQUAL(info.max_rx_queues, 3, "queues %u", info.max_rx_queues);
	rte_eth_macaddr_get(pa, &mac_a);
	rte_eth_macaddr_get(pb, &mac_b);
	TEST_ASSERT(!rte_is_same_ether_addr(&mac_a, &mac_b), "same address on both ends");
	TEST_ASSERT_EQUAL(xstat(pa, "sessions"), 1, "sessions on A");
	TEST_ASSERT_EQUAL(xstat(pb, "sessions"), 1, "sessions on B");
	return 0;
}

/* Every length that matters, zero copy and packing as they come by default. */
static int
test_sizes(void)
{
	TEST_ASSERT_SUCCESS(pair_create("", "", 1, MAX_LEN, MAX_LEN, big_pool), "pair");
	TEST_ASSERT_SUCCESS(sizes_both_ways(big_pool, 0), "mbuf-sized segments");
	TEST_ASSERT(xstat(pa, "tx_zero_copy_frames") > 0, "nothing sent without a copy");
	TEST_ASSERT(xstat(pb, "rx_zero_copy_frames") > 0, "nothing received without a copy");
	/* segments too small to be frames of their own */
	TEST_ASSERT_SUCCESS(sizes_both_ways(big_pool, 700), "700-byte segments");
	return 0;
}

static int
test_sizes_copy(void)
{
	TEST_ASSERT_SUCCESS(pair_create(",zero_copy=0", ",zero_copy=0", 1, MAX_LEN, MAX_LEN,
		big_pool), "pair");
	TEST_ASSERT_SUCCESS(sizes_both_ways(big_pool, 0), "copy");
	TEST_ASSERT_EQUAL(xstat(pa, "tx_zero_copy_frames"), 0, "zero copy although off");
	TEST_ASSERT_EQUAL(xstat(pb, "rx_zero_copy_frames"), 0, "zero copy although off");
	return 0;
}

static int
test_sizes_no_pack(void)
{
	TEST_ASSERT_SUCCESS(pair_create(",pack=0", ",pack=0", 1, MAX_LEN, MAX_LEN, big_pool), "pair");
	TEST_ASSERT_SUCCESS(sizes_both_ways(big_pool, 0), "no packing");
	/* one frame or more for every packet */
	TEST_ASSERT(xstat(pa, "tx_frames") >= 20 * RTE_DIM(edge_lens), "packed although off");
	return 0;
}

/* Mbufs smaller than a frame: received packets are chains, made by copying. */
static int
test_sizes_small_mbufs(void)
{
	TEST_ASSERT_SUCCESS(pair_create("", "", 1, MAX_LEN, MAX_LEN, small_pool), "pair");
	TEST_ASSERT_SUCCESS(sizes_both_ways(small_pool, 0), "small mbufs");
	TEST_ASSERT_EQUAL(xstat(pb, "rx_zero_copy_frames"), 0, "zero copy into small mbufs");
	return 0;
}

static int
test_packing(void)
{
	struct xfer x = { .queue = 0, .count = 3200, .lens = small_len, .nb_lens = 1,
		.rx_burst = BURST, .mp = big_pool };

	TEST_ASSERT_SUCCESS(pair_create("", "", 1, 1500, 1500, big_pool), "pair");
	x.tx_port = pa;
	x.rx_port = pb;
	TEST_ASSERT_SUCCESS(xfer_run(&x), "A to B");
	/* a burst of 32 packets of 64 bytes is one frame */
	TEST_ASSERT(xstat(pa, "tx_frames") <= x.count / 16, "%" PRIu64 " frames for %u packets",
		xstat(pa, "tx_frames"), x.count);
	return 0;
}

static int
test_queues(void)
{
	struct xfer x = { .count = 300, .lens = edge_lens, .nb_lens = 12, .rx_burst = BURST,
		.mp = big_pool };
	struct rte_eth_stats stats;
	struct rte_mbuf *m;
	uint16_t q;

	TEST_ASSERT_SUCCESS(pair_create("", "", 3, 9000, 9000, big_pool), "pair");
	for (q = 0; q < 3; q++) {
		x.queue = q;
		x.tx_port = pa;
		x.rx_port = pb;
		TEST_ASSERT_SUCCESS(xfer_run(&x), "A to B on queue %u", q);
		x.tx_port = pb;
		x.rx_port = pa;
		TEST_ASSERT_SUCCESS(xfer_run(&x), "B to A on queue %u", q);
		/* nothing strays into another queue */
		TEST_ASSERT_EQUAL(rte_eth_rx_burst(pb, (q + 1) % 3, &m, 1), 0, "stray packet");
	}
	TEST_ASSERT_SUCCESS(rte_eth_stats_get(pa, &stats), "stats");
	TEST_ASSERT_EQUAL(stats.opackets, 900, "opackets %" PRIu64, stats.opackets);
	TEST_ASSERT_EQUAL(stats.ipackets, 900, "ipackets %" PRIu64, stats.ipackets);
	TEST_ASSERT_EQUAL(stats.ibytes, stats.obytes, "bytes in and out differ");
	TEST_ASSERT_EQUAL(stats.ierrors + stats.oerrors, 0, "errors");
	return 0;
}

static int
test_reopen(void)
{
	struct xfer x = { .count = 512, .lens = edge_lens, .nb_lens = 18,
		.rx_burst = BURST, .mp = big_pool };
	uint16_t q;

	TEST_ASSERT_SUCCESS(pair_create("", "", 3, 9000, 9000, big_pool), "pair");
	/* Remove the first endpoint entirely. B keeps the link and its locks. */
	TEST_ASSERT_SUCCESS(rte_vdev_uninit(PORT_A), "remove A");
	TEST_ASSERT_SUCCESS(wait_link(pb, 0, 1000), "B stayed up");
	TEST_ASSERT_SUCCESS(port_setup(PORT_A, LOOP_DEV, 3, 9000, big_pool, &pa), "replace A");
	TEST_ASSERT_SUCCESS(rte_eth_dev_start(pa), "start new A");
	TEST_ASSERT_SUCCESS(wait_link(pa, 1, 3000), "no session on new A");
	TEST_ASSERT_SUCCESS(wait_link(pb, 1, 3000), "no session on B");
	for (q = 0; q < 3; q++) {
		x.queue = q;
		x.tx_port = pb;
		x.rx_port = pa;
		TEST_ASSERT_SUCCESS(xfer_run(&x), "B to new A on queue %u", q);
	}
	return 0;
}

static uint32_t
xfer_thread(void *arg)
{
	return xfer_run(arg) != 0;
}

/* One thread per direction of each queue, with distinct packet lengths. */
static int
test_parallel_queues(void)
{
	static const uint32_t lengths[] = { 128, 1514, 4092, 4093, 8192, 9014 };
	struct xfer x[RTE_DIM(lengths)];
	rte_thread_t tid[RTE_DIM(lengths)];
	struct rte_eth_stats stats;
	unsigned int i, started = 0;
	uint32_t result;
	int ret = 0;

	TEST_ASSERT_SUCCESS(pair_create(",pack=0", ",pack=0", 3, 9000, 9000, big_pool), "pair");
	for (i = 0; i < RTE_DIM(x); i++) {
		x[i] = (struct xfer){
			.tx_port = i % 2 == 0 ? pa : pb, .rx_port = i % 2 == 0 ? pb : pa,
			.queue = i / 2, .count = 8197, .lens = &lengths[i], .nb_lens = 1,
			.rx_burst = BURST, .mp = big_pool,
		};
		if (rte_thread_create(&tid[i], NULL, xfer_thread, &x[i]) != 0)
			break;
		started++;
	}
	for (i = 0; i < started; i++)
		if (rte_thread_join(tid[i], &result) != 0 || result != 0)
			ret = -1;
	TEST_ASSERT_EQUAL(started, RTE_DIM(x), "thread creation failed");
	TEST_ASSERT_SUCCESS(ret, "parallel transfer");
	TEST_ASSERT_SUCCESS(rte_eth_stats_get(pa, &stats), "stats");
	TEST_ASSERT_EQUAL(stats.opackets, 3 * x[0].count, "A to B");
	TEST_ASSERT_EQUAL(stats.ipackets, 3 * x[0].count, "B to A");
	TEST_ASSERT_EQUAL(stats.ierrors + stats.oerrors, 0, "errors");
	return 0;
}

static int
test_oversize(void)
{
	struct xfer x = { .queue = 0, .count = 10, .lens = small_len, .nb_lens = 1,
		.rx_burst = BURST, .mp = big_pool };
	struct rte_mbuf *m, *rx;
	int i;

	/* B takes 1500 + header, A may send more */
	TEST_ASSERT_SUCCESS(pair_create("", "", 1, 9000, 1500, big_pool), "pair");
	m = pkt_make(big_pool, 0, 3000, 0);
	TEST_ASSERT_NOT_NULL(m, "mbuf");
	TEST_ASSERT_EQUAL(rte_eth_tx_burst(pa, 0, &m, 1), 1, "send");
	for (i = 0; i < 100 && xstat(pb, "rx_oversize_packets") == 0; i++) {
		TEST_ASSERT_EQUAL(rte_eth_rx_burst(pb, 0, &rx, 1), 0, "oversize packet delivered");
		rte_delay_ms(1);
	}
	TEST_ASSERT_EQUAL(xstat(pb, "rx_oversize_packets"), 1, "not counted");
	/* and the port goes on */
	x.tx_port = pa;
	x.rx_port = pb;
	TEST_ASSERT_SUCCESS(xfer_run(&x), "after the oversize packet");
	return 0;
}

static int
test_stop_start(void)
{
	struct xfer x = { .queue = 0, .count = 2000, .lens = edge_lens, .nb_lens = 16,
		.rx_burst = BURST, .mp = big_pool };
	int i;

	TEST_ASSERT_SUCCESS(pair_create("", "", 1, 9000, 9000, big_pool), "pair");
	x.tx_port = pa;
	x.rx_port = pb;
	for (i = 0; i < 3; i++) {
		TEST_ASSERT_SUCCESS(xfer_run(&x), "round %d", i);
		TEST_ASSERT_SUCCESS(rte_eth_dev_stop(pa), "stop A");
		/* A said bye: B knows at its next look */
		TEST_ASSERT_SUCCESS(wait_link(pb, 0, 1000), "B did not see A stop");
		TEST_ASSERT_SUCCESS(rte_eth_dev_start(pa), "start A");
		TEST_ASSERT_SUCCESS(wait_link(pa, 1, 3000), "no new session on A");
		TEST_ASSERT_SUCCESS(wait_link(pb, 1, 3000), "no new session on B");
	}
	TEST_ASSERT_SUCCESS(xfer_run(&x), "last round");
	TEST_ASSERT_EQUAL(xstat(pb, "sessions"), 4, "sessions on B");
	TEST_ASSERT_EQUAL(xstat(pb, "rx_frame_errors"), 0, "frame errors on B");
	return 0;
}

/* The peer goes without a word: found by its silence. */
static int
test_peer_silent(void)
{
	TEST_ASSERT_SUCCESS(pair_create(",bye=0", ",peer_timeout_ms=300", 1, 1500, 1500, big_pool),
		"pair");
	TEST_ASSERT_SUCCESS(rte_eth_dev_stop(pa), "stop A");
	TEST_ASSERT(wait_link(pb, 0, 150) != 0, "B gave up before its timeout");
	TEST_ASSERT_SUCCESS(wait_link(pb, 0, 2000), "B did not notice");
	TEST_ASSERT_EQUAL(xstat(pb, "peer_lost"), 1, "peer_lost on B");
	TEST_ASSERT_SUCCESS(rte_eth_dev_start(pa), "start A");
	TEST_ASSERT_SUCCESS(wait_link(pb, 1, 3000), "no new session on B");
	return 0;
}

/*
 * One end is replaced at once, without a word, while the other has frames
 * on their way. The new end takes these frames into its new queues, so the
 * counts of the two ends no longer fit: unless queues are made anew before
 * the next session, a sender faster than its receiver loses frames in it.
 */
static int
test_peer_replaced(void)
{
	struct xfer x = { .queue = 0, .lens = frame_len, .nb_lens = 1, .mp = big_pool };
	struct rte_mbuf *m[64];
	uint64_t realigns;
	uint16_t n, i;

	TEST_ASSERT_SUCCESS(pair_create("", ",bye=0", 1, 9000, 9000, big_pool), "pair");
	x.tx_port = pa;
	x.rx_port = pb;
	x.count = 10;
	x.rx_burst = BURST;
	TEST_ASSERT_SUCCESS(xfer_run(&x), "first packets");

	TEST_ASSERT_SUCCESS(rte_eth_dev_stop(pb), "stop B");
	for (i = 0; i < RTE_DIM(m); i++) {
		m[i] = pkt_make(big_pool, i, 4000, 0);
		TEST_ASSERT_NOT_NULL(m[i], "mbuf");
	}
	n = rte_eth_tx_burst(pa, 0, m, RTE_DIM(m));
	rte_pktmbuf_free_bulk(m + n, RTE_DIM(m) - n);
	TEST_ASSERT(n > 0, "A could not queue anything");
	TEST_ASSERT_SUCCESS(rte_eth_dev_start(pb), "start B");

	/* A learns of the new B, both go down and find each other again. */
	for (i = 0; i < 1000 && xstat(pa, "sessions") < 2; i++)
		rte_delay_ms(5);
	TEST_ASSERT_SUCCESS(wait_link(pa, 1, 3000), "no new session on A");
	TEST_ASSERT_SUCCESS(wait_link(pb, 1, 3000), "no new session on B");
	realigns = xstat(pa, "queue_realigns") + xstat(pb, "queue_realigns");
	TEST_ASSERT(realigns >= 1, "queues were not made anew");

	/* The receiver takes 2 packets for every 32 offered. */
	x.count = 5000;
	x.rx_burst = 2;
	TEST_ASSERT_SUCCESS(xfer_run(&x), "A to B, slow receiver");
	x.tx_port = pb;
	x.rx_port = pa;
	TEST_ASSERT_SUCCESS(xfer_run(&x), "B to A, slow receiver");
	TEST_ASSERT_EQUAL(xstat(pa, "rx_frame_errors"), 0, "frame errors on A");
	TEST_ASSERT_EQUAL(xstat(pb, "rx_frame_errors"), 0, "frame errors on B");
	return 0;
}

/* Enough frames for the device's 16-bit counts to wrap, with a slow receiver. */
static int
test_count_wrap(void)
{
	struct xfer x = { .queue = 0, .count = 150000, .lens = frame_len, .nb_lens = 1,
		.rx_burst = 8, .mp = big_pool };

	TEST_ASSERT_SUCCESS(pair_create(",pack=0", ",pack=0", 1, 9000, 9000, big_pool), "pair");
	x.tx_port = pa;
	x.rx_port = pb;
	TEST_ASSERT_SUCCESS(xfer_run(&x), "A to B");
	TEST_ASSERT(xstat(pa, "tx_frames") >= 150000, "frames");
	TEST_ASSERT_EQUAL(xstat(pb, "rx_frame_errors"), 0, "frame errors on B");
	return 0;
}

static int
suite_setup(void)
{
	big_pool = rte_pktmbuf_pool_create("tbt_test_big", 8191, 64, 0, BIG_ROOM, SOCKET_ID_ANY);
	small_pool = rte_pktmbuf_pool_create("tbt_test_small", 8191, 64, 0, SMALL_ROOM,
		SOCKET_ID_ANY);
	TEST_ASSERT_NOT_NULL(big_pool, "pool");
	TEST_ASSERT_NOT_NULL(small_pool, "pool");
	return 0;
}

static void
suite_teardown(void)
{
	rte_mempool_free(big_pool);
	rte_mempool_free(small_pool);
	big_pool = NULL;
	small_pool = NULL;
}

/* No test may leave mbufs behind in the driver. */
static void
case_teardown(void)
{
	pair_destroy();
	if (rte_mempool_avail_count(big_pool) != 8191 || rte_mempool_avail_count(small_pool) != 8191)
		printf("WARNING: mbufs not returned: %u and %u left of 8191\n",
			rte_mempool_avail_count(big_pool), rte_mempool_avail_count(small_pool));
}

static struct unit_test_suite test_pmd_thunderbolt_suite = {
	.suite_name = "Thunderbolt PMD unit test suite",
	.setup = suite_setup,
	.teardown = suite_teardown,
	.unit_test_cases = {
		TEST_CASE_ST(NULL, case_teardown, test_link),
		TEST_CASE_ST(NULL, case_teardown, test_sizes),
		TEST_CASE_ST(NULL, case_teardown, test_sizes_copy),
		TEST_CASE_ST(NULL, case_teardown, test_sizes_no_pack),
		TEST_CASE_ST(NULL, case_teardown, test_sizes_small_mbufs),
		TEST_CASE_ST(NULL, case_teardown, test_packing),
		TEST_CASE_ST(NULL, case_teardown, test_queues),
		TEST_CASE_ST(NULL, case_teardown, test_parallel_queues),
		TEST_CASE_ST(NULL, case_teardown, test_reopen),
		TEST_CASE_ST(NULL, case_teardown, test_oversize),
		TEST_CASE_ST(NULL, case_teardown, test_stop_start),
		TEST_CASE_ST(NULL, case_teardown, test_peer_silent),
		TEST_CASE_ST(NULL, case_teardown, test_peer_replaced),
		TEST_CASE_ST(NULL, case_teardown, test_count_wrap),
		TEST_CASES_END()
	}
};

static int
test_pmd_thunderbolt(void)
{
	return unit_test_suite_runner(&test_pmd_thunderbolt_suite);
}

REGISTER_DRIVER_TEST(thunderbolt_pmd_autotest, test_pmd_thunderbolt);
