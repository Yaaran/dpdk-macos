/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

/*
 * dpdk-hostif: lets macOS use a network card that DPDK has.
 *
 * The primary process of a card: it runs the card's driver and passes
 * macOS's share of the traffic between the card and an interface of macOS
 * (the HostIf driver extension, port net_hostif). The interface has the
 * card's own address. Other DPDK programs attach as secondary processes
 * and use receive and transmit queues of their own: queue 0 is this
 * program's, and each --app-mac gets the next queue, with a rule in the
 * card that puts frames for that address there. A card that takes no such
 * rule still sends on that queue, but its frames come in on queue 0 with
 * all the rest: this program sorts them out and hands them over in a ring
 * named hostif_rx_<queue>, which the other program reads in place of the
 * receive queue.
 */

#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_bitops.h>
#include <rte_dev.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_flow.h>
#include <rte_log.h>
#include <rte_mbuf.h>
#include <rte_ring.h>
#include <rte_stdatomic.h>
#include <rte_bus_vdev.h>
#include <rte_pmd_hostif.h>

#define HOSTIF_VDEV "net_hostif0"
#define BURST 32
#define MAX_APPS 15
#define IDLE_SPINS 2000   /* polls with nothing before a nap */
#define NAP_US 100

#define STOP_SIGNAL RTE_BIT32(0)
#define STOP_REMOVED RTE_BIT32(1)
static RTE_ATOMIC(uint32_t) stop_reason;
static struct rte_ether_addr app_mac[MAX_APPS];
static unsigned int nb_apps;
/* Not NULL: the card has no rule for this address, its frames go here. */
static struct rte_ring *app_ring[MAX_APPS];
static unsigned int nb_sorted;
#define APP_RING_SIZE 1024
static const char *card_name;
static uint16_t nb_desc = 512;
static struct rte_ether_addr host_mac;
static bool supervised;
#define BUSY_SPINS 4096

static void
on_signal(int sig __rte_unused)
{
	rte_atomic_fetch_or_explicit(&stop_reason, STOP_SIGNAL, rte_memory_order_relaxed);
}

/* The card was pulled: its registers are gone, nothing more is said to it. */
static void
on_device_event(const char *name __rte_unused, enum rte_dev_event_type type,
		void *arg __rte_unused)
{
	if (type == RTE_DEV_EVENT_REMOVE)
		rte_atomic_fetch_or_explicit(&stop_reason, STOP_REMOVED, rte_memory_order_relaxed);
}

static inline bool
stopping(void)
{
	return rte_atomic_load_explicit(&stop_reason, rte_memory_order_relaxed) != 0;
}

static void
exit_if_removed(const char *name)
{
	uint32_t reason = rte_atomic_load_explicit(&stop_reason, rte_memory_order_relaxed);

	if ((reason & STOP_REMOVED) != 0) {
		/* Even EAL cleanup can access the card's registers. */
		fprintf(stderr, "%s is gone: unplugged, or the system sleeps\n", name);
		fflush(stdout);
		_exit(3);
	}
}

static bool
supervisor_gone(pid_t parent)
{
	if (supervised && (parent <= 1 || getppid() != parent)) {
		fprintf(stderr, "the supervisor is gone\n");
		return true;
	}
	return false;
}

static void
usage(const char *prog)
{
	printf("%s [EAL options] -- [--port <name>] [--app-mac <address>]... [--desc <n>]\n"
		"  --port <name>        the card to share (default: the first port)\n"
		"  --app-mac <address>  give a secondary process the next queue, with the frames\n"
		"                       for this distinct unicast address (up to %d times)\n"
		"  --desc <n>           descriptors in each queue of the card (default 512)\n"
		"  --host-mac <address> the address of macOS's interface (default: the card's own)\n"
		"  --supervised         stop when the program that started this one ends\n",
		prog, MAX_APPS);
}

static int
parse_args(int argc, char **argv)
{
	static const struct option options[] = {
		{ "port", required_argument, NULL, 'p' },
		{ "app-mac", required_argument, NULL, 'a' },
		{ "desc", required_argument, NULL, 'd' },
		{ "host-mac", required_argument, NULL, 'm' },
		{ "supervised", no_argument, NULL, 's' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	unsigned long desc;
	char *end;
	int opt;

	while ((opt = getopt_long(argc, argv, "p:a:d:m:h", options, NULL)) != -1) {
		switch (opt) {
		case 'p':
			card_name = optarg;
			break;
		case 'a':
			if (nb_apps == MAX_APPS ||
					rte_ether_unformat_addr(optarg, &app_mac[nb_apps]) < 0 ||
					!rte_is_valid_assigned_ether_addr(&app_mac[nb_apps])) {
				fprintf(stderr, "bad or too many --app-mac: %s\n", optarg);
				return -1;
			}
			nb_apps++;
			break;
		case 'm':
			if (rte_ether_unformat_addr(optarg, &host_mac) < 0 ||
					!rte_is_valid_assigned_ether_addr(&host_mac)) {
				fprintf(stderr, "bad --host-mac: %s\n", optarg);
				return -1;
			}
			break;
		case 's':
			supervised = true;
			break;
		case 'd':
			errno = 0;
			desc = strtoul(optarg, &end, 0);
			if (!isdigit((unsigned char)*optarg) || errno != 0 || *end != '\0' ||
					desc == 0 || desc > UINT16_MAX) {
				fprintf(stderr, "bad --desc: %s\n", optarg);
				return -1;
			}
			nb_desc = (uint16_t)desc;
			break;
		default:
			usage(argv[0]);
			return -1;
		}
	}
	if (optind != argc) {
		usage(argv[0]);
		return -1;
	}
	return 0;
}

/* Each destination must identify one queue, including queue zero for macOS. */
static int
check_addresses(uint16_t port)
{
	struct rte_ether_addr host = host_mac;
	unsigned int i, j;

	if (rte_is_zero_ether_addr(&host) && rte_eth_macaddr_get(port, &host) != 0) {
		fprintf(stderr, "cannot read the card's address\n");
		return -1;
	}
	for (i = 0; i < nb_apps; i++) {
		if (rte_is_same_ether_addr(&app_mac[i], &host)) {
			fprintf(stderr, "--app-mac %u is the address of macOS\n", i + 1);
			return -1;
		}
		for (j = 0; j < i; j++) {
			if (rte_is_same_ether_addr(&app_mac[i], &app_mac[j])) {
				fprintf(stderr, "--app-mac %u repeats %u\n", i + 1, j + 1);
				return -1;
			}
		}
	}
	return 0;
}

/* Frames for one address go to one queue of the card. */
static int
steer(uint16_t port, const struct rte_ether_addr *mac, uint16_t queue)
{
	struct rte_flow_attr attr = { .ingress = 1 };
	struct rte_flow_item_eth spec = { 0 }, mask = { 0 };
	struct rte_flow_item pattern[] = {
		{ .type = RTE_FLOW_ITEM_TYPE_ETH, .spec = &spec, .mask = &mask },
		{ .type = RTE_FLOW_ITEM_TYPE_END },
	};
	struct rte_flow_action_queue to = { .index = queue };
	struct rte_flow_action actions[] = {
		{ .type = RTE_FLOW_ACTION_TYPE_QUEUE, .conf = &to },
		{ .type = RTE_FLOW_ACTION_TYPE_END },
	};
	struct rte_flow_error error = { 0 };
	char text[RTE_ETHER_ADDR_FMT_SIZE];

	spec.hdr.dst_addr = *mac;
	memset(&mask.hdr.dst_addr, 0xff, sizeof(mask.hdr.dst_addr));
	rte_ether_format_addr(text, sizeof(text), mac);
	if (rte_flow_create(port, &attr, pattern, actions, &error) == NULL) {
		fprintf(stderr, "the card takes no rule for %s to queue %u: %s\n", text, queue,
			error.message != NULL ? error.message : "no reason given");
		return -1;
	}
	printf("frames for %s go to queue %u\n", text, queue);
	return 0;
}

/* The card has no rule for this address: this program does the sorting. */
static int
sort(uint16_t port, unsigned int app)
{
	char name[RTE_RING_NAMESIZE], text[RTE_ETHER_ADDR_FMT_SIZE];
	int ret;

	rte_ether_format_addr(text, sizeof(text), &app_mac[app]);
	snprintf(name, sizeof(name), "hostif_rx_%u", app + 1);
	app_ring[app] = rte_ring_create(name, APP_RING_SIZE, rte_eth_dev_socket_id(port),
		RING_F_SP_ENQ | RING_F_SC_DEQ);
	if (app_ring[app] == NULL) {
		fprintf(stderr, "no ring %s: %s\n", name, rte_strerror(rte_errno));
		return -1;
	}
	/* The card must let the address in at all. */
	ret = rte_eth_dev_mac_addr_add(port, &app_mac[app], 0);
	if (ret < 0 && !stopping())
		ret = rte_eth_promiscuous_enable(port);
	if (ret < 0) {
		fprintf(stderr, "the card does not let %s in: %s\n", text, rte_strerror(-ret));
		return -1;
	}
	nb_sorted++;
	printf("frames for %s go to the ring %s\n", text, name);
	return 0;
}

/*
 * What came in on queue 0: frames for another program go to its ring, the
 * rest is closed up at the front for macOS. A program that does not read
 * loses its frames, nobody else's.
 */
static inline uint16_t
sort_burst(struct rte_mbuf **bufs, uint16_t nb, uint64_t *lost)
{
	uint16_t kept = 0, b;
	unsigned int i;

	for (b = 0; b < nb; b++) {
		uint8_t buf[RTE_ETHER_ADDR_LEN];
		const void *dst = rte_pktmbuf_read(bufs[b], 0, sizeof(buf), buf);

		if (unlikely(dst == NULL)) {
			bufs[kept++] = bufs[b];
			continue;
		}
		for (i = 0; i < nb_apps; i++)
			if (app_ring[i] != NULL &&
					memcmp(dst, app_mac[i].addr_bytes, sizeof(buf)) == 0)
				break;
		if (likely(i == nb_apps)) {
			bufs[kept++] = bufs[b];
		} else if (rte_ring_enqueue(app_ring[i], bufs[b]) != 0) {
			rte_pktmbuf_free(bufs[b]);
			(*lost)++;
		}
	}
	return kept;
}

static int
card_start(uint16_t port, struct rte_mempool *pool, uint32_t link_speeds)
{
	struct rte_eth_conf conf = { 0 };
	struct rte_eth_dev_info info;
	uint16_t queues = (uint16_t)(1 + nb_apps), rxd = nb_desc, txd = nb_desc, q;
	int socket = rte_eth_dev_socket_id(port), ret;

	if (stopping())
		return -EINTR;
	ret = rte_eth_dev_info_get(port, &info);
	if (ret < 0)
		return ret;
	if (queues > info.max_rx_queues || queues > info.max_tx_queues) {
		fprintf(stderr, "the card has %u queues: room for %u --app-mac\n",
			RTE_MIN(info.max_rx_queues, info.max_tx_queues),
			RTE_MIN(info.max_rx_queues, info.max_tx_queues) - 1);
		return -1;
	}
	conf.link_speeds = link_speeds;
	if (stopping())
		return -EINTR;
	ret = rte_eth_dev_configure(port, queues, queues, &conf);
	if (ret == 0 && !stopping())
		ret = rte_eth_dev_adjust_nb_rx_tx_desc(port, &rxd, &txd);
	for (q = 0; ret == 0 && q < queues && !stopping(); q++) {
		ret = rte_eth_rx_queue_setup(port, q, rxd, socket, NULL, pool);
		if (ret == 0 && !stopping())
			ret = rte_eth_tx_queue_setup(port, q, txd, socket, NULL);
	}
	if (stopping())
		return -EINTR;
	if (ret == 0)
		ret = rte_eth_dev_start(port);
	if (ret < 0)
		fprintf(stderr, "cannot start the card: %s\n", rte_strerror(-ret));
	return ret;
}

/*
 * The user chose a speed for the interface in macOS: the card is started
 * again with it. Fixed if the card can be, else as the one speed offered to
 * the other end. What other programs had of the card is given to them again.
 */
static int
card_relink(uint16_t card, struct rte_mempool *pool, uint32_t speed, uint32_t full)
{
	uint32_t one = speed == 0 ? RTE_ETH_LINK_SPEED_AUTONEG :
		rte_eth_speed_bitflag(speed, full ? RTE_ETH_LINK_FULL_DUPLEX : RTE_ETH_LINK_HALF_DUPLEX);
	unsigned int i;
	int ret;

	printf("macOS chose %s%u Mb/s%s for the card\n", speed == 0 ? "automatic, " : "", speed,
		speed != 0 && !full ? " half duplex" : "");
	ret = rte_eth_dev_stop(card);
	if (ret < 0) {
		fprintf(stderr, "cannot stop the card: %s\n", rte_strerror(-ret));
		return ret;
	}
	ret = speed == 0 ? -1 : card_start(card, pool, one | RTE_ETH_LINK_SPEED_FIXED);
	if (ret < 0 && !stopping())
		ret = card_start(card, pool, one);
	if (ret < 0 && speed != 0 && !stopping()) {
		printf("the card does not take it: back to automatic\n");
		ret = card_start(card, pool, RTE_ETH_LINK_SPEED_AUTONEG);
	}
	if (ret < 0)
		return ret;
	/* A secondary already using a hardware queue cannot switch to a ring. */
	for (i = 0; i < nb_apps && !stopping(); i++)
		if (app_ring[i] == NULL && steer(card, &app_mac[i], (uint16_t)(i + 1)) < 0)
			return -EIO;
	if (!stopping() && rte_eth_allmulticast_enable(card) < 0)
		fprintf(stderr, "cannot enable all multicast on the card\n");
	fflush(stdout);
	return 0;
}

/* Send all of it or let go of what the other side has no room for. */
static inline void
pass(uint16_t to, struct rte_mbuf **bufs, uint16_t nb, uint64_t *lost)
{
	uint16_t sent = rte_eth_tx_burst(to, 0, bufs, nb);

	if (unlikely(sent < nb)) {
		*lost += nb - sent;
		rte_pktmbuf_free_bulk(bufs + sent, nb - sent);
	}
}

int
main(int argc, char **argv)
{
	struct rte_mbuf *bufs[BURST];
	struct rte_mempool *pool;
	struct rte_eth_dev_info info;
	const char *device;
	uint64_t lost_to_host = 0, lost_to_card = 0, lost_to_apps = 0, next_link, link_period;
	char devargs[RTE_ETH_NAME_MAX_LEN + 48], name[RTE_ETH_NAME_MAX_LEN];
	uint16_t card = RTE_MAX_ETHPORTS, host, port;
	unsigned int idle = 0, busy = 0, i;
	pid_t parent = getppid();
	int ret, status = EXIT_FAILURE;

	ret = rte_eal_init(argc, argv);
	if (ret < 0)
		rte_exit(EXIT_FAILURE, "cannot start the EAL\n");
	argc -= ret;
	argv += ret;
	if (parse_args(argc, argv) < 0 || supervisor_gone(parent))
		goto cleanup;
	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		rte_exit(EXIT_FAILURE, "this is the primary process of a card\n");

	if (card_name != NULL) {
		if (rte_eth_dev_get_port_by_name(card_name, &card) != 0)
			rte_exit(EXIT_FAILURE, "no port %s\n", card_name);
	} else {
		RTE_ETH_FOREACH_DEV(port) {
			card = port;
			break;
		}
		if (card == RTE_MAX_ETHPORTS)
			rte_exit(EXIT_FAILURE, "no card: is it with the PCIPass extension?\n");
	}
	if (rte_eth_dev_get_name_by_port(card, name, sizeof(name)) != 0 ||
			rte_eth_dev_info_get(card, &info) != 0 || check_addresses(card) != 0)
		goto cleanup;
	device = info.device != NULL ? rte_dev_name(info.device) : name;
	if (device == NULL || rte_dev_event_callback_register(device, on_device_event, NULL) < 0) {
		fprintf(stderr, "cannot monitor removal of %s\n", name);
		goto cleanup;
	}
	if (signal(SIGINT, on_signal) == SIG_ERR || signal(SIGTERM, on_signal) == SIG_ERR)
		goto unwatch;
	exit_if_removed(name);
	if (!rte_is_zero_ether_addr(&host_mac))
		snprintf(devargs, sizeof(devargs), "follow=%s,mac=" RTE_ETHER_ADDR_PRT_FMT,
			name, RTE_ETHER_ADDR_BYTES(&host_mac));
	else
		snprintf(devargs, sizeof(devargs), "follow=%s", name);
	if (rte_vdev_init(HOSTIF_VDEV, devargs) < 0 ||
			rte_eth_dev_get_port_by_name(HOSTIF_VDEV, &host) != 0) {
		fprintf(stderr, "no port for macOS: is the HostIf extension installed?\n");
		goto unwatch;
	}

	pool = rte_pktmbuf_pool_create("hostif", 8192 + 2 * nb_desc * (1 + nb_apps), 256, 0,
		RTE_MBUF_DEFAULT_BUF_SIZE, rte_eth_dev_socket_id(card));
	if (pool == NULL) {
		fprintf(stderr, "no memory for frames: %s\n", rte_strerror(rte_errno));
		goto close_ports;
	}
	if (supervisor_gone(parent) || card_start(card, pool, RTE_ETH_LINK_SPEED_AUTONEG) < 0)
		goto close_ports;
	for (i = 0; i < nb_apps && !stopping(); i++)
		if (steer(card, &app_mac[i], (uint16_t)(i + 1)) < 0 &&
				(stopping() || sort(card, i) < 0))
			goto close_ports;
	if (stopping())
		goto close_ports;
	/* All that is not another program's is macOS's: also what is for everybody. */
	if (rte_eth_allmulticast_enable(card) < 0)
		fprintf(stderr, "cannot enable all multicast on the card\n");

	{
		struct rte_eth_conf conf = { 0 };

		if (rte_eth_dev_configure(host, 1, 1, &conf) < 0 ||
				rte_eth_rx_queue_setup(host, 0, 256, SOCKET_ID_ANY, NULL, pool) < 0 ||
				rte_eth_tx_queue_setup(host, 0, 256, SOCKET_ID_ANY, NULL) < 0 ||
				stopping() || rte_eth_dev_start(host) < 0) {
			fprintf(stderr, "the port for macOS does not start\n");
			goto close_ports;
		}
	}
	if (stopping() || supervisor_gone(parent))
		goto close_ports;
	printf("macOS shares %s\n", name);
	fflush(stdout);

	status = EXIT_SUCCESS;
	link_period = rte_get_timer_hz() / 4;
	next_link = rte_get_timer_cycles();
	while (!stopping()) {
		uint16_t from_card = rte_eth_rx_burst(card, 0, bufs, BURST);

		if (from_card > 0) {
			uint16_t for_host = nb_sorted == 0 ? from_card :
				sort_burst(bufs, from_card, &lost_to_apps);

			if (for_host > 0)
				pass(host, bufs, for_host, &lost_to_host);
		}
		uint16_t from_host = rte_eth_rx_burst(host, 0, bufs, BURST);

		if (unlikely(stopping())) {
			rte_pktmbuf_free_bulk(bufs, from_host);
			lost_to_card += from_host;
			break;
		}
		if (from_host > 0)
			pass(card, bufs, from_host, &lost_to_card);
		if (from_card + from_host > 0) {
			idle = 0;
			/* Busy without end: the cable is still seen to, now and then. */
			if (++busy < BUSY_SPINS)
				continue;
		} else if (++idle < IDLE_SPINS) {
			continue;
		} else {
			/* Nothing for a while: let the processor go. */
			usleep(NAP_US);
		}
		busy = 0;
		if (rte_get_timer_cycles() >= next_link) {
			struct rte_eth_link link;
			uint32_t want_speed = 0, want_full = 1;

			if (stopping() || supervisor_gone(parent))
				break;
			/* Reading the port's link tells macOS what the card's is. */
			if (rte_eth_link_get_nowait(host, &link) < 0) {
				status = EXIT_FAILURE;
				break;
			}
			ret = rte_pmd_hostif_wanted(host, &want_speed, &want_full);
			if (ret < 0 || (ret == 1 && !stopping() &&
					card_relink(card, pool, want_speed, want_full) < 0)) {
				status = EXIT_FAILURE;
				break;
			}
			next_link = rte_get_timer_cycles() + link_period;
		}
	}

	printf("stopping: %" PRIu64 " frames lost towards macOS, %" PRIu64 " towards the card, %"
		PRIu64 " towards other programs\n", lost_to_host, lost_to_card, lost_to_apps);
close_ports:
	/* A card that is gone is not waited for, and macOS sees this process end. */
	fflush(stdout);
	exit_if_removed(name);
	if (rte_eth_dev_stop(host) < 0)
		status = EXIT_FAILURE;
	if (rte_eth_dev_close(host) < 0)
		status = EXIT_FAILURE;
	exit_if_removed(name);
	if (rte_eth_dev_stop(card) < 0)
		status = EXIT_FAILURE;
	exit_if_removed(name);
	if (rte_eth_dev_close(card) < 0)
		status = EXIT_FAILURE;
unwatch:
	do {
		ret = rte_dev_event_callback_unregister(NULL, on_device_event, NULL);
	} while (ret == -EAGAIN);
	exit_if_removed(name);
	if (ret < 0)
		status = EXIT_FAILURE;
cleanup:
	if (rte_eal_cleanup() != 0)
		status = EXIT_FAILURE;
	return status;
}
