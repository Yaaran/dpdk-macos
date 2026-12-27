/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

/* Probe and configure only. Starting a port would create a macOS interface. */
#include <errno.h>

#include <rte_bus_vdev.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_mbuf.h>
#include <rte_pmd_hostif.h>

#include "test.h"

#define PORT_A "net_hostif_test_a"
#define PORT_B "net_hostif_test_b"

static struct rte_mempool *pool;

static void
remove_ports(void)
{
	rte_vdev_uninit(PORT_B);
	rte_vdev_uninit(PORT_A);
	rte_mempool_free(pool);
	pool = NULL;
}

static int
test_args(void)
{
	static const char * const bad_args[] = {
		"mac=00:00:00:00:00:00",
		"mac=ff:ff:ff:ff:ff:ff",
		"mac=01:11:22:33:44:55",
		"mac=02:11:22:33:44:55,mac=02:11:22:33:44:56",
		"follow=",
		"follow=a,follow=b",
	};
	const struct rte_ether_addr expected = { .addr_bytes = { 2, 1, 2, 3, 4, 5 } };
	struct rte_ether_addr mac;
	unsigned int i;
	uint16_t port;

	for (i = 0; i < RTE_DIM(bad_args); i++)
		TEST_ASSERT_FAIL(rte_vdev_init(PORT_A, bad_args[i]), "accepted %s", bad_args[i]);
	TEST_ASSERT_SUCCESS(rte_vdev_init(PORT_A, "mac=02:01:02:03:04:05"), "valid MAC");
	TEST_ASSERT_SUCCESS(rte_eth_dev_get_port_by_name(PORT_A, &port), "port lookup");
	TEST_ASSERT_SUCCESS(rte_eth_macaddr_get(port, &mac), "MAC lookup");
	TEST_ASSERT(rte_is_same_ether_addr(&mac, &expected), "wrong MAC");
	return TEST_SUCCESS;
}

static int
test_follow(void)
{
	TEST_ASSERT_FAIL(rte_vdev_init(PORT_A, "follow=" PORT_A), "self reference");
	TEST_ASSERT_SUCCESS(rte_vdev_init(PORT_A, "follow=" PORT_B), "forward reference");
	TEST_ASSERT_FAIL(rte_vdev_init(PORT_B, "follow=" PORT_A), "two-port cycle");
	TEST_ASSERT_SUCCESS(rte_vdev_init(PORT_B, ""), "end of chain");
	return TEST_SUCCESS;
}

static int
test_link_request(void)
{
	uint32_t speed = UINT32_MAX, full_duplex = UINT32_MAX;
	uint16_t port;

	TEST_ASSERT_EQUAL(rte_pmd_hostif_wanted(RTE_MAX_ETHPORTS, &speed, &full_duplex),
			-ENODEV, "accepted an invalid port");
	TEST_ASSERT_SUCCESS(rte_vdev_init(PORT_A, ""), "probe");
	TEST_ASSERT_SUCCESS(rte_eth_dev_get_port_by_name(PORT_A, &port), "port lookup");
	TEST_ASSERT_SUCCESS(rte_pmd_hostif_wanted(port, &speed, &full_duplex),
			"unexpected link request before attach");
	TEST_ASSERT_EQUAL(speed, UINT32_MAX, "speed changed without a request");
	TEST_ASSERT_EQUAL(full_duplex, UINT32_MAX, "duplex changed without a request");
	return TEST_SUCCESS;
}

static int
test_rx_room(void)
{
	const uint16_t room = RTE_PKTMBUF_HEADROOM + RTE_ETHER_MAX_VLAN_FRAME_LEN -
			RTE_ETHER_CRC_LEN;
	struct rte_eth_conf conf = { 0 };
	struct rte_eth_dev_info info;
	uint16_t port, mtu;

	TEST_ASSERT_SUCCESS(rte_vdev_init(PORT_A, ""), "probe");
	TEST_ASSERT_SUCCESS(rte_eth_dev_get_port_by_name(PORT_A, &port), "port lookup");
	TEST_ASSERT_SUCCESS(rte_eth_dev_info_get(port, &info), "device info");
	TEST_ASSERT_EQUAL(info.max_rx_queues, 1, "Rx queue count");
	TEST_ASSERT_EQUAL(info.max_tx_queues, 1, "Tx queue count");
	TEST_ASSERT((info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_SCATTER) == 0, "scattered Rx");
	TEST_ASSERT((info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS) != 0, "segmented Tx");
	TEST_ASSERT_EQUAL(info.max_rx_pktlen - info.max_mtu,
			RTE_ETHER_HDR_LEN + RTE_VLAN_HLEN + RTE_ETHER_CRC_LEN, "frame overhead");
	pool = rte_pktmbuf_pool_create("hostif_rx_test", 31, 0, 0, room, SOCKET_ID_ANY);
	TEST_ASSERT_NOT_NULL(pool, "pool creation");
	conf.rxmode.mtu = RTE_ETHER_MTU + 1;
	TEST_ASSERT_SUCCESS(rte_eth_dev_configure(port, 1, 1, &conf), "configure");
	TEST_ASSERT_FAIL(rte_eth_rx_queue_setup(port, 0, 256, SOCKET_ID_ANY, NULL, pool),
			"accepted a pool one byte too small");
	TEST_ASSERT_SUCCESS(rte_eth_dev_set_mtu(port, RTE_ETHER_MTU), "reduce MTU");
	TEST_ASSERT_SUCCESS(rte_eth_rx_queue_setup(port, 0, 256, SOCKET_ID_ANY, NULL, pool),
			"rejected an exact fit");
	TEST_ASSERT_FAIL(rte_eth_dev_set_mtu(port, RTE_ETHER_MTU + 1), "increased MTU");
	TEST_ASSERT_SUCCESS(rte_eth_dev_get_mtu(port, &mtu), "get MTU");
	TEST_ASSERT_EQUAL(mtu, RTE_ETHER_MTU, "MTU changed on failure");
	TEST_ASSERT_SUCCESS(rte_eth_dev_configure(port, 0, 1, &conf), "remove Rx queue");
	TEST_ASSERT_SUCCESS(rte_eth_dev_set_mtu(port, info.max_mtu), "stale pool limit");
	return TEST_SUCCESS;
}

static struct unit_test_suite hostif_suite = {
	.suite_name = "HostIf PMD",
	.unit_test_cases = {
		TEST_CASE_ST(NULL, remove_ports, test_args),
		TEST_CASE_ST(NULL, remove_ports, test_follow),
		TEST_CASE_ST(NULL, remove_ports, test_link_request),
		TEST_CASE_ST(NULL, remove_ports, test_rx_room),
		TEST_CASES_END()
	}
};

static int
test_pmd_hostif(void)
{
	uint16_t port;

	if (rte_eth_dev_get_port_by_name(PORT_A, &port) == 0 ||
			rte_eth_dev_get_port_by_name(PORT_B, &port) == 0)
		return TEST_SKIPPED;
	return unit_test_suite_runner(&hostif_suite);
}

REGISTER_DRIVER_TEST(hostif_pmd_autotest, test_pmd_hostif);
