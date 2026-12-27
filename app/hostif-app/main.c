/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

/*
 * dpdk-hostif-app: the smallest program that uses a card next to macOS.
 *
 * A secondary process of dpdk-hostif. It has one queue of the card, the one
 * of its --app-mac there: it sends on that transmit queue, and receives
 * from the ring hostif_rx_<queue> if dpdk-hostif sorts for it, else from
 * the receive queue. As a check it asks who has an address (an ARP probe,
 * one a second) and counts the answers, which come to its own address only.
 */

#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>

#include <rte_eal.h>
#include <rte_arp.h>
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_mbuf.h>
#include <rte_ring.h>
#include <rte_stdatomic.h>

#define BURST 32

static RTE_ATOMIC(bool) stop;

static void
on_signal(int sig __rte_unused)
{
	rte_atomic_store_explicit(&stop, true, rte_memory_order_relaxed);
}

static unsigned int
positive_number(const char *arg, unsigned int max)
{
	unsigned long value;
	char *end;

	if (!isdigit((unsigned char)*arg))
		return 0;
	errno = 0;
	value = strtoul(arg, &end, 0);
	if (errno != 0 || *end != '\0' || value > max)
		return 0;
	return (unsigned int)value;
}

static struct rte_mbuf *
probe(struct rte_mempool *pool, const struct rte_ether_addr *mac, uint32_t target)
{
	struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
	struct rte_ether_hdr *eth;
	struct rte_arp_hdr *arp;

	if (m == NULL)
		return NULL;
	eth = (struct rte_ether_hdr *)rte_pktmbuf_append(m, RTE_ETHER_MIN_LEN - RTE_ETHER_CRC_LEN);
	if (eth == NULL) {
		rte_pktmbuf_free(m);
		return NULL;
	}
	memset(eth, 0, RTE_ETHER_MIN_LEN - RTE_ETHER_CRC_LEN);
	memset(&eth->dst_addr, 0xff, RTE_ETHER_ADDR_LEN);
	eth->src_addr = *mac;
	eth->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP);
	arp = (struct rte_arp_hdr *)(eth + 1);
	arp->arp_hardware = rte_cpu_to_be_16(RTE_ARP_HRD_ETHER);
	arp->arp_protocol = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
	arp->arp_hlen = RTE_ETHER_ADDR_LEN;
	arp->arp_plen = 4;
	arp->arp_opcode = rte_cpu_to_be_16(RTE_ARP_OP_REQUEST);
	arp->arp_data.arp_sha = *mac;
	/* No address of its own: a probe, which the owner still answers. */
	arp->arp_data.arp_sip = 0;
	arp->arp_data.arp_tip = target;
	return m;
}

static bool
read_answer(const struct rte_mbuf *m, const struct rte_ether_addr *mac, uint32_t target,
		struct rte_ether_addr *sender)
{
	struct arp_packet {
		struct rte_ether_hdr eth;
		struct rte_arp_hdr arp;
	} buf;
	const struct arp_packet *pkt = rte_pktmbuf_read(m, 0, sizeof(buf), &buf);

	if (pkt == NULL || pkt->eth.ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP) ||
			!rte_is_same_ether_addr(&pkt->eth.dst_addr, mac) ||
			pkt->arp.arp_hardware != rte_cpu_to_be_16(RTE_ARP_HRD_ETHER) ||
			pkt->arp.arp_protocol != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4) ||
			pkt->arp.arp_hlen != RTE_ETHER_ADDR_LEN || pkt->arp.arp_plen != 4 ||
			pkt->arp.arp_opcode != rte_cpu_to_be_16(RTE_ARP_OP_REPLY) ||
			pkt->arp.arp_data.arp_sip != target || pkt->arp.arp_data.arp_tip != 0 ||
			!rte_is_same_ether_addr(&pkt->arp.arp_data.arp_tha, mac) ||
			!rte_is_valid_assigned_ether_addr(&pkt->arp.arp_data.arp_sha))
		return false;
	*sender = pkt->arp.arp_data.arp_sha;
	return true;
}

int
main(int argc, char **argv)
{
	static const struct option options[] = {
		{ "queue", required_argument, NULL, 'q' },
		{ "mac", required_argument, NULL, 'm' },
		{ "ask", required_argument, NULL, 'a' },
		{ "count", required_argument, NULL, 'c' },
		{ NULL, 0, NULL, 0 },
	};
	struct rte_ether_addr mac = { 0 };
	struct rte_eth_dev_info info;
	struct rte_mbuf *bufs[BURST];
	struct rte_mempool *pool;
	struct rte_ring *ring;
	struct in_addr target = { 0 };
	char name[RTE_RING_NAMESIZE];
	unsigned int count = 5, sent = 0, answers = 0, others = 0;
	uint16_t port = RTE_MAX_ETHPORTS, p, queue = 1;
	bool lost = false;
	uint64_t next;
	int ret, opt;

	ret = rte_eal_init(argc, argv);
	if (ret < 0)
		rte_exit(EXIT_FAILURE, "cannot start the EAL\n");
	argc -= ret;
	argv += ret;
	while ((opt = getopt_long(argc, argv, "q:m:a:c:", options, NULL)) != -1) {
		switch (opt) {
		case 'q':
			queue = (uint16_t)positive_number(optarg, UINT16_MAX);
			if (queue == 0)
				rte_exit(EXIT_FAILURE, "bad --queue: %s (0 is reserved)\n",
					optarg);
			break;
		case 'm':
			if (rte_ether_unformat_addr(optarg, &mac) != 0)
				rte_exit(EXIT_FAILURE, "bad --mac: %s\n", optarg);
			break;
		case 'a':
			if (inet_pton(AF_INET, optarg, &target) != 1)
				rte_exit(EXIT_FAILURE, "bad --ask: %s\n", optarg);
			break;
		case 'c':
			count = positive_number(optarg, UINT_MAX);
			if (count == 0)
				rte_exit(EXIT_FAILURE, "bad --count: %s\n", optarg);
			break;
		default:
			printf("%s [EAL options] -- [--queue <n>] --mac <address> "
				"--ask <IPv4 address> [--count <n>]\n", argv[0]);
			return EXIT_FAILURE;
		}
	}
	if (rte_eal_process_type() != RTE_PROC_SECONDARY ||
			!rte_is_valid_assigned_ether_addr(&mac) || target.s_addr == 0)
		rte_exit(EXIT_FAILURE, "a secondary process, with --mac and --ask\n");
	/* The card is the first port: the one for macOS comes after it. */
	RTE_ETH_FOREACH_DEV(p) {
		port = p;
		break;
	}
	pool = rte_mempool_lookup("hostif");
	if (port == RTE_MAX_ETHPORTS || pool == NULL)
		rte_exit(EXIT_FAILURE, "no card or no frames: is dpdk-hostif running?\n");
	snprintf(name, sizeof(name), "hostif_rx_%u", queue);
	ring = rte_ring_lookup(name);
	/* A sorted application reads a ring but still needs its own Tx queue. */
	if (rte_eth_dev_info_get(port, &info) != 0 || queue >= info.nb_tx_queues ||
			(ring == NULL && queue >= info.nb_rx_queues))
		rte_exit(EXIT_FAILURE, "queue %u is not configured on port %u\n", queue, port);
	printf("queue %u, receiving from %s\n", queue, ring != NULL ? name : "the card");
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	next = rte_get_timer_cycles();
	while (!rte_atomic_load_explicit(&stop, rte_memory_order_relaxed) &&
			(sent < count || rte_get_timer_cycles() < next)) {
		uint16_t nb, i;

		/* The last reply also needs the primary's queues and packet pool. */
		if (rte_eal_primary_proc_alive(NULL) == 0) {
			lost = true;
			break;
		}
		if (sent < count && rte_get_timer_cycles() >= next) {
			struct rte_mbuf *m = probe(pool, &mac, target.s_addr);

			if (m == NULL || rte_eth_tx_burst(port, queue, &m, 1) != 1) {
				rte_pktmbuf_free(m);
				fprintf(stderr, "cannot send on queue %u\n", queue);
				break;
			}
			sent++;
			next = rte_get_timer_cycles() + rte_get_timer_hz();
		}
		nb = ring != NULL ?
			(uint16_t)rte_ring_dequeue_burst(ring, (void **)bufs, BURST, NULL) :
			rte_eth_rx_burst(port, queue, bufs, BURST);
		for (i = 0; i < nb; i++) {
			struct rte_ether_addr sender;

			if (read_answer(bufs[i], &mac, target.s_addr, &sender)) {
				char text[RTE_ETHER_ADDR_FMT_SIZE];

				rte_ether_format_addr(text, sizeof(text), &sender);
				printf("answer %u: %s is at %s\n", ++answers,
					inet_ntoa(target), text);
			} else {
				others++;
			}
		}
		rte_pktmbuf_free_bulk(bufs, nb);
		if (nb == 0)
			usleep(1000);
	}
	printf("%u asked, %u answers, %u other frames\n", sent, answers, others);
	fflush(stdout);
	/* The card is not this program's to stop. */
	if (lost || rte_eal_primary_proc_alive(NULL) == 0) {
		fprintf(stderr, "dpdk-hostif has stopped\n");
		lost = true;
	} else {
		rte_mempool_cache_flush(NULL, pool);
	}
	if (rte_eal_cleanup() != 0 || lost)
		return EXIT_FAILURE;
	return sent == count && answers > 0 ? 0 : 1;
}
