/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2018 Intel Corporation
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <rte_bus_vdev.h>
#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_eth_ring.h>
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_memzone.h>
#include <rte_pdump.h>
#include <rte_ring.h>
#include <rte_stdatomic.h>
#include <rte_thread.h>

#include "process.h"
#include "sample_packet_forward.h"
#include "test.h"

#define PDUMP_ZONE "test_pdump"
#define PDUMP_RING "pdump_loop"
#define PDUMP_DEVICE "net_ring_" PDUMP_RING
#define FRAME_SIZE (RTE_ETHER_MIN_LEN - RTE_ETHER_CRC_LEN)

struct pdump_test {
	RTE_ATOMIC(bool) send;
	RTE_ATOMIC(bool) stop;
	struct rte_mempool *pool;
	struct rte_ring *loop;
	struct rte_ring *capture;
	uint16_t port;
};

static int
forward_packet(struct pdump_test *test, uint8_t value)
{
	struct rte_mbuf *pkt = rte_pktmbuf_alloc(test->pool);
	void *data;

	if (pkt == NULL)
		return TEST_FAILED;
	data = rte_pktmbuf_append(pkt, FRAME_SIZE);
	if (data == NULL) {
		rte_pktmbuf_free(pkt);
		return TEST_FAILED;
	}
	memset(data, value, FRAME_SIZE);
	if (rte_eth_tx_burst(test->port, 0, &pkt, 1) != 1) {
		rte_pktmbuf_free(pkt);
		return TEST_FAILED;
	}
	/* Change the payload on the virtual wire to distinguish RX from TX. */
	if (rte_ring_dequeue(test->loop, (void **)&pkt) != 0)
		return TEST_FAILED;
	memset(rte_pktmbuf_mtod(pkt, void *), value + 2, FRAME_SIZE);
	if (rte_ring_enqueue(test->loop, pkt) != 0) {
		rte_pktmbuf_free(pkt);
		return TEST_FAILED;
	}
	if (rte_eth_rx_burst(test->port, 0, &pkt, 1) != 1)
		return TEST_FAILED;
	rte_pktmbuf_free(pkt);
	return TEST_SUCCESS;
}

static uint32_t
send_pkts(void *arg)
{
	struct pdump_test *test = arg;

	while (!rte_atomic_load_explicit(&test->stop, rte_memory_order_relaxed)) {
		if (!rte_atomic_load_explicit(&test->send, rte_memory_order_acquire)) {
			rte_delay_us_sleep(100);
			continue;
		}
		if (forward_packet(test, 1) != TEST_SUCCESS)
			return 1;
		rte_atomic_store_explicit(&test->send, false, rte_memory_order_release);
	}
	return 0;
}

/* Serialize the two producers on the same queue. Only change capture
 * callbacks between bursts, when both datapaths are idle.
 */
static int
check_capture(struct pdump_test *test, uint32_t flags)
{
	unsigned int copies = flags == RTE_PDUMP_FLAG_RXTX ? 2 : (flags != 0);
	uint64_t start = rte_get_timer_cycles();
	struct rte_mbuf *pkt;
	uint8_t expected[FRAME_SIZE];

	rte_atomic_store_explicit(&test->send, true, rte_memory_order_release);
	while (rte_atomic_load_explicit(&test->send, rte_memory_order_acquire)) {
		TEST_ASSERT(rte_get_timer_cycles() - start < rte_get_timer_hz() * 2,
				"Primary forwarding timed out");
		rte_delay_us_sleep(100);
	}
	TEST_ASSERT_SUCCESS(forward_packet(test, 2), "Secondary forwarding failed");
	TEST_ASSERT_EQUAL(rte_ring_count(test->capture), copies * 2, "Wrong capture count");
	for (unsigned int i = 0; i < copies * 2; i++) {
		bool rx = flags == RTE_PDUMP_FLAG_RX || (copies == 2 && i % 2 != 0);
		bool valid;

		TEST_ASSERT_SUCCESS(rte_ring_dequeue(test->capture, (void **)&pkt),
				"Missing captured packet");
		memset(expected, (i < copies ? 1 : 2) + (rx ? 2 : 0), sizeof(expected));
		valid = rte_pktmbuf_data_len(pkt) == sizeof(expected) &&
				rte_pktmbuf_pkt_len(pkt) == sizeof(expected) &&
				memcmp(rte_pktmbuf_mtod(pkt, void *), expected, FRAME_SIZE) == 0;
		rte_pktmbuf_free(pkt);
		TEST_ASSERT(valid, "Unexpected packet contents");
	}
	return TEST_SUCCESS;
}

static int
test_capture(struct pdump_test *test, uint32_t flags, bool by_name)
{
	char name[] = PDUMP_DEVICE;
	unsigned int copies = flags == RTE_PDUMP_FLAG_RXTX ? 2 : 1;
	int ret, disable;

	if (by_name)
		ret = rte_pdump_enable_by_deviceid(name, 0, flags, test->capture, test->pool, NULL);
	else
		ret = rte_pdump_enable(test->port, 0, flags, test->capture, test->pool, NULL);
	TEST_ASSERT_SUCCESS(ret, "Cannot enable pdump");
	ret = check_capture(test, flags);
	if (by_name)
		disable = rte_pdump_disable_by_deviceid(name, 0, flags);
	else
		disable = rte_pdump_disable(test->port, 0, flags);
	TEST_ASSERT_SUCCESS(disable, "Cannot disable pdump");
	TEST_ASSERT_SUCCESS(ret, "Capture failed");
	TEST_ASSERT_SUCCESS(check_capture(test, 0), "Capture still active");
	printf("pdump flags=%u by %s: captured %u packets\n", flags,
			by_name ? "device name" : "port ID", copies * 2);
	return TEST_SUCCESS;
}

int
test_pdump_secondary(void)
{
	static const uint32_t flags[] = {
		RTE_PDUMP_FLAG_TX, RTE_PDUMP_FLAG_RX, RTE_PDUMP_FLAG_RXTX,
	};
	const struct rte_memzone *mz = rte_memzone_lookup(PDUMP_ZONE);
	struct pdump_test *test;
	uint16_t port;
	int ret = TEST_SUCCESS;

	TEST_ASSERT_EQUAL(rte_eal_process_type(), RTE_PROC_SECONDARY, "Expected a secondary");
	TEST_ASSERT_NOT_NULL(mz, "Missing primary configuration");
	test = mz->addr;
	TEST_ASSERT_SUCCESS(rte_eth_dev_get_port_by_name(PDUMP_DEVICE, &port), "No ring device");
	TEST_ASSERT_EQUAL(port, test->port, "Wrong port");
	/* The primary forwards callback requests to every secondary. */
	TEST_ASSERT_SUCCESS(rte_pdump_init(), "Cannot initialize secondary pdump");
	for (unsigned int i = 0; i < RTE_DIM(flags); i++) {
		if (test_capture(test, flags[i], false) != 0 ||
				test_capture(test, flags[i], true) != 0) {
			ret = TEST_FAILED;
			break;
		}
	}
	if (rte_pdump_uninit() != 0)
		ret = TEST_FAILED;
	return ret;
}

static void
drain_ring(struct rte_ring *ring)
{
	struct rte_mbuf *pkt;

	if (ring == NULL)
		return;
	while (rte_ring_dequeue(ring, (void **)&pkt) == 0)
		rte_pktmbuf_free(pkt);
	rte_ring_free(ring);
}

static int
test_pdump(void)
{
	char core[32];
	const char *const argv[] = {
		prgname, "--lcores", core, "--proc-type=secondary", file_prefix_arg(),
	};
	const struct rte_memzone *mz;
	struct pdump_test *test;
	rte_thread_t thread;
	uint32_t result;
	int port, ret;

	if (RTE_EXEC_ENV_IS_FREEBSD || rte_eal_process_type() != RTE_PROC_PRIMARY)
		return TEST_SKIPPED;
	ret = check_mp_support();
	if (ret != TEST_SUCCESS)
		return ret;
	TEST_ASSERT_SUCCESS(process_lcore_arg(rte_get_main_lcore(), core, sizeof(core)),
			"No CPU assigned to the main lcore");
	mz = rte_memzone_reserve(PDUMP_ZONE, sizeof(*test), SOCKET_ID_ANY, 0);
	TEST_ASSERT_NOT_NULL(mz, "Cannot allocate pdump test configuration");
	test = mz->addr;
	memset(test, 0, sizeof(*test));
	ret = TEST_FAILED;
	test->loop = rte_ring_create(PDUMP_RING, RING_SIZE, rte_socket_id(), 0);
	test->capture = rte_ring_create("pdump_capture", RING_SIZE, rte_socket_id(), 0);
	test->pool = rte_pktmbuf_pool_create("pdump_pool", NB_MBUF, 0, 0,
			RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
	if (test->loop == NULL || test->capture == NULL || test->pool == NULL)
		goto free_resources;
	port = rte_eth_from_ring(test->loop);
	if (port < 0)
		goto free_resources;
	test->port = port;
	if (test_dev_start(port, test->pool) != 0)
		goto remove_port;
	if (rte_pdump_init() != 0)
		goto stop_port;
	if (rte_thread_create(&thread, NULL, send_pkts, test) == 0) {
		int status = process_dup(argv, RTE_DIM(argv), "test_pdump_secondary");

		rte_atomic_store_explicit(&test->stop, true, rte_memory_order_relaxed);
		TEST_ASSERT_SUCCESS(rte_thread_join(thread, &result), "Cannot join sender");
		if (result == 0 && status == 0)
			ret = TEST_SUCCESS;
	}
	if (rte_pdump_uninit() != 0)
		ret = TEST_FAILED;
stop_port:
	if (rte_eth_dev_stop(port) != 0)
		ret = TEST_FAILED;
remove_port:
	if (rte_vdev_uninit(PDUMP_DEVICE) != 0)
		ret = TEST_FAILED;
free_resources:
	drain_ring(test->loop);
	drain_ring(test->capture);
	if (test->pool != NULL && rte_mempool_in_use_count(test->pool) != 0)
		ret = TEST_FAILED;
	rte_mempool_free(test->pool);
	if (rte_memzone_free(mz) != 0)
		ret = TEST_FAILED;
	return ret;
}

REGISTER_FAST_TEST(pdump_autotest, NOHUGE_SKIP, ASAN_SKIP, test_pdump);
