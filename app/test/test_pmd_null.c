/* SPDX-License-Identifier: BSD-3-Clause */

#include <errno.h>

#include <rte_bus_vdev.h>
#include <rte_ethdev.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>

#include "test.h"

#define NULL_PORT "net_null_test_copy"
static struct rte_mempool *pool;

static int
setup(void)
{
	pool = rte_pktmbuf_pool_create("null_copy_pool", 63, 0, 0,
			RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
	TEST_ASSERT_NOT_NULL(pool, "cannot allocate packet pool");
	return TEST_SUCCESS;
}

static void
teardown(void)
{
	rte_mempool_free(pool);
}

static int
open_port(uint16_t *port, const char *args)
{
	const struct rte_eth_conf conf = { 0 };
	int ret;

	ret = rte_vdev_init(NULL_PORT, args);
	if (ret != 0)
		return ret;
	ret = rte_eth_dev_get_port_by_name(NULL_PORT, port);
	if (ret == 0)
		ret = rte_eth_dev_configure(*port, 1, 1, &conf);
	if (ret == 0)
		ret = rte_eth_rx_queue_setup(*port, 0, 128, SOCKET_ID_ANY, NULL, pool);
	if (ret == 0)
		ret = rte_eth_tx_queue_setup(*port, 0, 128, SOCKET_ID_ANY, NULL);
	if (ret != 0)
		rte_vdev_uninit(NULL_PORT);
	return ret;
}

static int
test_copy_tx(void)
{
	struct rte_mbuf *pkts[8];
	unsigned int avail = rte_mempool_avail_count(pool);
	uint16_t port, rx = 0, tx = 0;
	int ret;

	TEST_ASSERT_SUCCESS(open_port(&port, "copy=1,size=128"), "cannot set up null port");
	ret = rte_eth_dev_start(port);
	if (ret == 0) {
		rx = rte_eth_rx_burst(port, 0, pkts, RTE_DIM(pkts));
		tx = rte_eth_tx_burst(port, 0, pkts, rx);
		rte_pktmbuf_free_bulk(pkts + tx, rx - tx);
		ret = rte_eth_dev_stop(port);
	}
	TEST_ASSERT_SUCCESS(rte_vdev_uninit(NULL_PORT), "cannot remove null port");
	TEST_ASSERT_SUCCESS(ret, "null port start or stop failed");
	TEST_ASSERT_EQUAL(rx, RTE_DIM(pkts), "short Rx burst");
	TEST_ASSERT_EQUAL(tx, rx, "short Tx burst");
	TEST_ASSERT_EQUAL(rte_mempool_avail_count(pool), avail, "copy Tx retained packets");
	return TEST_SUCCESS;
}

static int
test_queue_cleanup(void)
{
	struct rte_malloc_socket_stats before, after;
	uint16_t port;
	int socket = rte_socket_id();

	/* Warm up shared ethdev data: looking up the closed port during
	 * vdev removal can allocate the shared memzone again.
	 */
	for (unsigned int i = 0; i < 2; i++) {
		int ret;

		TEST_ASSERT_SUCCESS(open_port(&port, "copy=1,size=128"), "cannot set up port");
		ret = rte_eth_dev_close(port);
		TEST_ASSERT_SUCCESS(rte_vdev_uninit(NULL_PORT), "cannot remove null port");
		TEST_ASSERT_SUCCESS(ret, "cannot close null port");
		if (i == 0)
			TEST_ASSERT_SUCCESS(rte_malloc_get_socket_stats(socket, &before),
					"no heap stats");
	}
	TEST_ASSERT_SUCCESS(rte_malloc_get_socket_stats(socket, &after), "no heap stats");
	TEST_ASSERT_EQUAL(after.alloc_count, before.alloc_count,
			"live allocations before %u, after %u", before.alloc_count,
			after.alloc_count);
	return TEST_SUCCESS;
}

static int
test_rx_room(void)
{
	char args[64];
	uint16_t port;
	unsigned int room = rte_pktmbuf_data_room_size(pool) - RTE_PKTMBUF_HEADROOM;

	for (unsigned int copy = 0; copy < 2; copy++) {
		int ret;

		snprintf(args, sizeof(args), "copy=%u,size=%u", copy, room);
		TEST_ASSERT_SUCCESS(open_port(&port, args), "cannot use full data room");
		TEST_ASSERT_SUCCESS(rte_vdev_uninit(NULL_PORT), "cannot remove null port");
		snprintf(args, sizeof(args), "copy=%u,size=%u", copy, room + 1);
		ret = open_port(&port, args);
		if (ret == 0)
			rte_vdev_uninit(NULL_PORT);
		TEST_ASSERT_EQUAL(ret, -EINVAL, "unexpected result for %s: %d", args, ret);
	}
	return TEST_SUCCESS;
}

static int
test_incompatible_args(void)
{
	int ret = rte_vdev_init(NULL_PORT, "copy=1,no-rx=1");

	if (ret == 0)
		rte_vdev_uninit(NULL_PORT);
	TEST_ASSERT_FAIL(ret, "accepted copy with no-rx");
	return TEST_SUCCESS;
}

static struct unit_test_suite null_suite = {
	.suite_name = "Null PMD packet and queue lifetime",
	.setup = setup,
	.teardown = teardown,
	.unit_test_cases = {
		TEST_CASE(test_copy_tx),
		TEST_CASE(test_queue_cleanup),
		TEST_CASE(test_rx_room),
		TEST_CASE(test_incompatible_args),
		TEST_CASES_END()
	}
};

static int
test_pmd_null(void)
{
	return unit_test_suite_runner(&null_suite);
}

REGISTER_FAST_TEST(null_pmd_autotest, NOHUGE_OK, ASAN_OK, test_pmd_null);
