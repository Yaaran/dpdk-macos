/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Stephen Hemminger
 */

#include "test.h"

#include "packet_burst_generator.h"
#include "process.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <unistd.h>

#ifdef RTE_EXEC_ENV_WINDOWS
#include <windows.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <net/if.h>
#endif

#include <pcap.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_bus_vdev.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_mempool.h>
#include <rte_ether.h>
#include <rte_stdatomic.h>
#include <rte_string_fns.h>
#include <rte_cycles.h>
#include <rte_ip.h>
#include <rte_udp.h>

#define SOCKET0 0
#define RING_SIZE 256
#define NB_MBUF 1024
#define NUM_PACKETS 64
#define MAX_PKT_BURST 32
#define PCAP_SNAPLEN 65535

/* Packet sizes to test */
#define PKT_SIZE_MIN 60
#define PKT_SIZE_SMALL 128
#define PKT_SIZE_MEDIUM 512
#define PKT_SIZE_LARGE 1024
#define PKT_SIZE_MTU 1500
#define PKT_SIZE_JUMBO 9000

static struct rte_mempool *mp;

/* Timestamp dynamic field access */
static int timestamp_dynfield_offset = -1;
static uint64_t timestamp_rx_dynflag;

/* Temporary file paths shared between tests */
static char tx_pcap_path[PATH_MAX];	/* test_tx_to_file -> test_rx_from_file */

/* Constants for multi-queue tests */
#define MULTI_QUEUE_NUM_QUEUES   4U
#define MULTI_QUEUE_NUM_PACKETS  100U
#define MULTI_QUEUE_BURST_SIZE   32U

/* MAC addresses for packet generation */
static struct rte_ether_addr src_mac;
static struct rte_ether_addr dst_mac = {
	.addr_bytes = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
};

/* Sample Ethernet/IPv4/UDP packet for testing */
static const uint8_t test_packet[] = {
	/* Ethernet header */
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  /* dst MAC (broadcast) */
	0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  /* src MAC */
	0x08, 0x00,                          /* EtherType: IPv4 */
	/* IPv4 header */
	0x45, 0x00, 0x00, 0x2e,              /* ver, ihl, tos, len */
	0x00, 0x01, 0x00, 0x00,              /* id, flags, frag */
	0x40, 0x11, 0x00, 0x00,              /* ttl, proto(UDP), csum */
	0x0a, 0x00, 0x00, 0x01,              /* src: 10.0.0.1 */
	0x0a, 0x00, 0x00, 0x02,              /* dst: 10.0.0.2 */
	/* UDP header */
	0x04, 0xd2, 0x04, 0xd2,              /* sport, dport (1234) */
	0x00, 0x1a, 0x00, 0x00,              /* len, csum */
	/* Payload: "Test packet!" */
	0x54, 0x65, 0x73, 0x74, 0x20, 0x70,
	0x61, 0x63, 0x6b, 0x65, 0x74, 0x21
};

/* Helper: Get timestamp from mbuf using dynamic field */
static inline rte_mbuf_timestamp_t
mbuf_timestamp_get(const struct rte_mbuf *mbuf)
{
	return *RTE_MBUF_DYNFIELD(mbuf, timestamp_dynfield_offset, rte_mbuf_timestamp_t *);
}

/* Helper: Check if mbuf has valid timestamp */
static inline int
mbuf_has_timestamp(const struct rte_mbuf *mbuf)
{
	return (mbuf->ol_flags & timestamp_rx_dynflag) != 0;
}

/* Helper: Initialize timestamp dynamic field access */
static int
timestamp_init(void)
{
	int offset;

	offset = rte_mbuf_dynfield_lookup(RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, NULL);
	if (offset < 0) {
		printf("Timestamp dynfield not registered\n");
		return -1;
	}
	timestamp_dynfield_offset = offset;

	offset = rte_mbuf_dynflag_lookup(RTE_MBUF_DYNFLAG_RX_TIMESTAMP_NAME, NULL);
	if (offset < 0) {
		printf("Timestamp dynflag not registered\n");
		return -1;
	}
	timestamp_rx_dynflag = RTE_BIT64(offset);
	return 0;
}

#ifdef RTE_EXEC_ENV_WINDOWS

/*
 * Helper: Create a unique temporary file path (Windows version)
 */
static int
create_temp_path(char *buf, size_t buflen, const char *prefix)
{
	char temp_dir[MAX_PATH];
	char temp_file[MAX_PATH];
	DWORD ret;

	ret = GetTempPathA(sizeof(temp_dir), temp_dir);
	if (ret == 0 || ret > sizeof(temp_dir))
		return -1;

	if (GetTempFileNameA(temp_dir, prefix, 0, temp_file) == 0)
		return -1;

	ret = snprintf(buf, buflen, "%s.pcap", temp_file);
	if (ret >= buflen) {
		DeleteFileA(temp_file);
		return -1;
	}

	if (MoveFileA(temp_file, buf) == 0) {
		DeleteFileA(temp_file);
		return -1;
	}

	return 0;
}

/*
 * Helper: Remove temporary file (Windows version)
 */
static inline void
remove_temp_file(const char *path)
{
	if (path[0] != '\0')
		DeleteFileA(path);
}

#else /* POSIX */

/*
 * Helper: Create a unique temporary file path (POSIX version)
 */
static int
create_temp_path(char *buf, size_t buflen, const char *prefix)
{
	int fd;

	snprintf(buf, buflen, "/tmp/%s_XXXXXX.pcap", prefix);
	fd = mkstemps(buf, 5);  /* 5 = strlen(".pcap") */
	if (fd < 0)
		return -1;
	close(fd);
	return 0;
}

/*
 * Helper: Remove temporary file (POSIX version)
 */
static inline void
remove_temp_file(const char *path)
{
	if (path[0] != '\0')
		unlink(path);
}

#endif /* RTE_EXEC_ENV_WINDOWS */

/*
 * Helper: Create a pcap file with test packets using libpcap
 */
static int
create_test_pcap(const char *path, unsigned int num_pkts)
{
	pcap_t *pd;
	pcap_dumper_t *dumper;
	struct pcap_pkthdr hdr;
	unsigned int i;

	pd = pcap_open_dead(DLT_EN10MB, PCAP_SNAPLEN);
	if (pd == NULL) {
		printf("pcap_open_dead failed\n");
		return -1;
	}

	dumper = pcap_dump_open(pd, path);
	if (dumper == NULL) {
		printf("pcap_dump_open failed: %s\n", pcap_geterr(pd));
		pcap_close(pd);
		return -1;
	}

	memset(&hdr, 0, sizeof(hdr));
	hdr.caplen = sizeof(test_packet);
	hdr.len = sizeof(test_packet);

	for (i = 0; i < num_pkts; i++) {
		hdr.ts.tv_sec = i;
		hdr.ts.tv_usec = 0;
		pcap_dump((u_char *)dumper, &hdr, test_packet);
	}

	pcap_dump_close(dumper);
	pcap_close(pd);
	return 0;
}

/*
 * Helper: Create pcap file with packets of specified size
 */
static int
create_sized_pcap(const char *path, unsigned int num_pkts, uint16_t pkt_size)
{
	pcap_t *pd;
	pcap_dumper_t *dumper;
	struct pcap_pkthdr hdr;
	uint8_t *pkt_data;
	unsigned int i;

	/* Minimum valid ethernet frame */
	if (pkt_size < 60)
		pkt_size = 60;

	pkt_data = calloc(1, pkt_size);
	if (pkt_data == NULL)
		return -1;

	/* Build ethernet header */
	struct rte_ether_hdr *eth_hdr = (struct rte_ether_hdr *)pkt_data;
	rte_ether_addr_copy(&src_mac, &eth_hdr->src_addr);
	rte_ether_addr_copy(&dst_mac, &eth_hdr->dst_addr);
	eth_hdr->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);

	/* Build IP header */
	struct rte_ipv4_hdr *ip_hdr = (struct rte_ipv4_hdr *)(eth_hdr + 1);
	uint16_t ip_len = pkt_size - sizeof(struct rte_ether_hdr);
	ip_hdr->version_ihl = RTE_IPV4_VHL_DEF;
	ip_hdr->total_length = rte_cpu_to_be_16(ip_len);
	ip_hdr->time_to_live = 64;
	ip_hdr->next_proto_id = IPPROTO_UDP;
	ip_hdr->src_addr = rte_cpu_to_be_32(IPV4_ADDR(10, 0, 0, 1));
	ip_hdr->dst_addr = rte_cpu_to_be_32(IPV4_ADDR(10, 0, 0, 2));
	ip_hdr->hdr_checksum = 0;
	ip_hdr->hdr_checksum = rte_ipv4_cksum(ip_hdr);

	/* Build UDP header */
	struct rte_udp_hdr *udp_hdr = (struct rte_udp_hdr *)(ip_hdr + 1);
	uint16_t udp_len = ip_len - sizeof(struct rte_ipv4_hdr);
	udp_hdr->src_port = rte_cpu_to_be_16(1234);
	udp_hdr->dst_port = rte_cpu_to_be_16(1234);
	udp_hdr->dgram_len = rte_cpu_to_be_16(udp_len);
	udp_hdr->dgram_cksum = 0;

	/* Fill payload with pattern */
	uint8_t *payload = (uint8_t *)(udp_hdr + 1);
	uint16_t payload_len = udp_len - sizeof(struct rte_udp_hdr);
	for (uint16_t j = 0; j < payload_len; j++)
		payload[j] = (uint8_t)(j & 0xFF);

	pd = pcap_open_dead(DLT_EN10MB, PCAP_SNAPLEN);
	if (pd == NULL) {
		free(pkt_data);
		return -1;
	}

	dumper = pcap_dump_open(pd, path);
	if (dumper == NULL) {
		pcap_close(pd);
		free(pkt_data);
		return -1;
	}

	memset(&hdr, 0, sizeof(hdr));
	hdr.caplen = pkt_size;
	hdr.len = pkt_size;

	for (i = 0; i < num_pkts; i++) {
		hdr.ts.tv_sec = i;
		hdr.ts.tv_usec = 0;
		/* Vary sequence byte in payload */
		payload[0] = (uint8_t)(i & 0xFF);
		pcap_dump((u_char *)dumper, &hdr, pkt_data);
	}

	pcap_dump_close(dumper);
	pcap_close(pd);
	free(pkt_data);
	return 0;
}

/*
 * Helper: Create pcap file with varied packet sizes
 */
static int
create_varied_pcap(const char *path, unsigned int num_pkts)
{
	static const uint16_t sizes[] = {
		PKT_SIZE_MIN, PKT_SIZE_SMALL, PKT_SIZE_MEDIUM,
		PKT_SIZE_LARGE, PKT_SIZE_MTU
	};
	pcap_t *pd;
	pcap_dumper_t *dumper;
	struct pcap_pkthdr hdr;
	uint8_t *pkt_data;
	unsigned int i;

	pkt_data = calloc(1, PKT_SIZE_MTU);
	if (pkt_data == NULL)
		return -1;

	pd = pcap_open_dead(DLT_EN10MB, PCAP_SNAPLEN);
	if (pd == NULL) {
		free(pkt_data);
		return -1;
	}

	dumper = pcap_dump_open(pd, path);
	if (dumper == NULL) {
		pcap_close(pd);
		free(pkt_data);
		return -1;
	}

	for (i = 0; i < num_pkts; i++) {
		uint16_t pkt_size = sizes[i % RTE_DIM(sizes)];

		memset(pkt_data, 0, pkt_size);

		/* Build ethernet header */
		struct rte_ether_hdr *eth_hdr = (struct rte_ether_hdr *)pkt_data;
		rte_ether_addr_copy(&src_mac, &eth_hdr->src_addr);
		rte_ether_addr_copy(&dst_mac, &eth_hdr->dst_addr);
		eth_hdr->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);

		/* Build IP header */
		struct rte_ipv4_hdr *ip_hdr = (struct rte_ipv4_hdr *)(eth_hdr + 1);
		uint16_t ip_len = pkt_size - sizeof(struct rte_ether_hdr);
		ip_hdr->version_ihl = RTE_IPV4_VHL_DEF;
		ip_hdr->total_length = rte_cpu_to_be_16(ip_len);
		ip_hdr->time_to_live = 64;
		ip_hdr->next_proto_id = IPPROTO_UDP;
		ip_hdr->src_addr = rte_cpu_to_be_32(IPV4_ADDR(10, 0, 0, 1));
		ip_hdr->dst_addr = rte_cpu_to_be_32(IPV4_ADDR(10, 0, 0, 2));
		ip_hdr->hdr_checksum = 0;
		ip_hdr->hdr_checksum = rte_ipv4_cksum(ip_hdr);

		/* Build UDP header */
		struct rte_udp_hdr *udp_hdr = (struct rte_udp_hdr *)(ip_hdr + 1);
		uint16_t udp_len = ip_len - sizeof(struct rte_ipv4_hdr);
		udp_hdr->src_port = rte_cpu_to_be_16(1234);
		udp_hdr->dst_port = rte_cpu_to_be_16(1234);
		udp_hdr->dgram_len = rte_cpu_to_be_16(udp_len);

		memset(&hdr, 0, sizeof(hdr));
		hdr.ts.tv_sec = i;
		hdr.caplen = pkt_size;
		hdr.len = pkt_size;

		pcap_dump((u_char *)dumper, &hdr, pkt_data);
	}

	pcap_dump_close(dumper);
	pcap_close(pd);
	free(pkt_data);
	return 0;
}

/*
 * Helper: Create pcap file with specific timestamps for testing
 */
static int
create_timestamped_pcap(const char *path, unsigned int num_pkts,
			uint32_t base_sec, uint32_t usec_increment)
{
	pcap_t *pd;
	pcap_dumper_t *dumper;
	struct pcap_pkthdr hdr;
	unsigned int i;

	pd = pcap_open_dead_with_tstamp_precision(DLT_EN10MB, PCAP_SNAPLEN,
						  PCAP_TSTAMP_PRECISION_MICRO);
	if (pd == NULL)
		return -1;

	dumper = pcap_dump_open(pd, path);
	if (dumper == NULL) {
		pcap_close(pd);
		return -1;
	}

	memset(&hdr, 0, sizeof(hdr));
	hdr.caplen = sizeof(test_packet);
	hdr.len = sizeof(test_packet);

	for (i = 0; i < num_pkts; i++) {
		uint64_t total_usec = (uint64_t)i * usec_increment;
		hdr.ts.tv_sec = base_sec + total_usec / 1000000;
		hdr.ts.tv_usec = total_usec % 1000000;
		pcap_dump((u_char *)dumper, &hdr, test_packet);
	}

	pcap_dump_close(dumper);
	pcap_close(pd);
	return 0;
}

/*
 * Helper: Count packets in a pcap file using libpcap
 */
static int
count_pcap_packets(const char *path)
{
	pcap_t *pd;
	char errbuf[PCAP_ERRBUF_SIZE];
	struct pcap_pkthdr *hdr;
	const u_char *data;
	int count = 0;
	int ret;

	pd = pcap_open_offline(path, errbuf);
	if (pd == NULL)
		return -1;

	while ((ret = pcap_next_ex(pd, &hdr, &data)) == 1)
		count++;

	pcap_close(pd);
	return ret == PCAP_ERROR_BREAK ? count : -1;
}

/*
 * Helper: Get packet sizes from pcap file
 */
static int
get_pcap_packet_sizes(const char *path, uint16_t *sizes, unsigned int max_pkts)
{
	pcap_t *pd;
	char errbuf[PCAP_ERRBUF_SIZE];
	struct pcap_pkthdr *hdr;
	const u_char *data;
	unsigned int count = 0;
	int ret;

	pd = pcap_open_offline(path, errbuf);
	if (pd == NULL)
		return -1;

	while ((ret = pcap_next_ex(pd, &hdr, &data)) == 1) {
		if (count == max_pkts || hdr->caplen > UINT16_MAX)
			break;
		sizes[count] = hdr->caplen;
		count++;
	}

	pcap_close(pd);
	return ret == PCAP_ERROR_BREAK ? (int)count : -1;
}

/*
 * Verify the file snapshot length and the lengths of the truncated packets.
 */
static int
verify_pcap_truncation(const char *path, uint32_t expected_caplen,
		       uint32_t expected_len, unsigned int *pkt_count)
{
	pcap_t *pd;
	char errbuf[PCAP_ERRBUF_SIZE];
	struct pcap_pkthdr *hdr;
	const u_char *data;
	unsigned int count = 0;
	int ret;

	pd = pcap_open_offline(path, errbuf);
	if (pd == NULL)
		return -1;

	if (pcap_snapshot(pd) != (int)expected_caplen) {
		printf("File snaplen=%d (expected %u)\n", pcap_snapshot(pd), expected_caplen);
		pcap_close(pd);
		return -1;
	}

	while ((ret = pcap_next_ex(pd, &hdr, &data)) == 1) {
		if (hdr->caplen != expected_caplen || hdr->len != expected_len) {
			printf("Packet %u: caplen=%u (expected %u), len=%u (expected %u)\n",
			       count, hdr->caplen, expected_caplen,
			       hdr->len, expected_len);
			pcap_close(pd);
			return -1;
		}
		count++;
	}

	pcap_close(pd);
	if (ret != PCAP_ERROR_BREAK)
		return -1;
	if (pkt_count != NULL)
		*pkt_count = count;
	return 0;
}

/*
 * Helper: Configure and start a pcap ethdev port with custom config
 */
static int
setup_pcap_port_conf(uint16_t port, const struct rte_eth_conf *conf)
{
	int ret;

	ret = rte_eth_dev_configure(port, 1, 1, conf);
	TEST_ASSERT(ret == 0, "Failed to configure port %u: %s",
		    port, rte_strerror(-ret));

	ret = rte_eth_rx_queue_setup(port, 0, RING_SIZE, SOCKET0, NULL, mp);
	TEST_ASSERT(ret == 0, "Failed to setup RX queue on port %u: %s",
		    port, rte_strerror(-ret));

	ret = rte_eth_tx_queue_setup(port, 0, RING_SIZE, SOCKET0, NULL);
	TEST_ASSERT(ret == 0, "Failed to setup TX queue on port %u: %s",
		    port, rte_strerror(-ret));

	ret = rte_eth_dev_start(port);
	TEST_ASSERT(ret == 0, "Failed to start port %u: %s",
		    port, rte_strerror(-ret));

	return 0;
}

/*
 * Helper: Configure and start a pcap ethdev port (default: timestamp offload)
 */
static int
setup_pcap_port(uint16_t port)
{
	struct rte_eth_conf port_conf = {
		.rxmode.offloads = RTE_ETH_RX_OFFLOAD_TIMESTAMP,
	};

	return setup_pcap_port_conf(port, &port_conf);
}

/*
 * Helper: Create a pcap vdev and return its port ID
 */
static int
create_pcap_vdev(const char *name, const char *devargs, uint16_t *port_id)
{
	int ret;

	ret = rte_vdev_init(name, devargs);
	TEST_ASSERT(ret == 0, "Failed to create vdev %s: %s",
		    name, rte_strerror(-ret));

	ret = rte_eth_dev_get_port_by_name(name, port_id);
	if (ret != 0)
		rte_vdev_uninit(name);
	TEST_ASSERT(ret == 0, "Failed to get port ID for %s", name);

	return 0;
}

/*
 * Helper: Cleanup a pcap vdev
 */
static void
cleanup_pcap_vdev(const char *name, uint16_t port_id)
{
	rte_eth_dev_stop(port_id);
	rte_vdev_uninit(name);
}

/*
 * Helper: Generate test packets using packet_burst_generator
 */
static int
generate_test_packets(struct rte_mempool *pool, struct rte_mbuf **mbufs,
		      unsigned int count, uint16_t pkt_len)
{
	struct rte_ether_hdr eth_hdr;
	struct rte_ipv4_hdr ip_hdr;
	struct rte_udp_hdr udp_hdr;
	uint16_t ip_pkt_data_len;
	int nb_pkt;

	/* Initialize ethernet header */
	initialize_eth_header(&eth_hdr, &src_mac, &dst_mac,
			      RTE_ETHER_TYPE_IPV4, 0, 0);

	/* Calculate IP payload length (total - eth - ip headers) */
	ip_pkt_data_len = pkt_len - sizeof(struct rte_ether_hdr) -
			  sizeof(struct rte_ipv4_hdr);

	/* Initialize UDP header */
	initialize_udp_header(&udp_hdr, 1234, 1234,
			      ip_pkt_data_len - sizeof(struct rte_udp_hdr));

	/* Initialize IPv4 header */
	initialize_ipv4_header(&ip_hdr, IPV4_ADDR(10, 0, 0, 1),
			       IPV4_ADDR(10, 0, 0, 2), ip_pkt_data_len);

	/* Generate packet burst */
	nb_pkt = generate_packet_burst(pool, mbufs, &eth_hdr, 0,
				       &ip_hdr, 1, &udp_hdr,
				       count, pkt_len, 1);

	return nb_pkt;
}

/*
 * Helper: Allocate mbufs and fill with test packet data (legacy method)
 */
static int
alloc_test_mbufs(struct rte_mbuf **mbufs, unsigned int count)
{
	unsigned int i;
	int ret;

	ret = rte_pktmbuf_alloc_bulk(mp, mbufs, count);
	if (ret != 0)
		return -1;

	for (i = 0; i < count; i++) {
		memcpy(rte_pktmbuf_mtod(mbufs[i], void *),
		       test_packet, sizeof(test_packet));
		mbufs[i]->data_len = sizeof(test_packet);
		mbufs[i]->pkt_len = sizeof(test_packet);
	}
	return 0;
}

/*
 * Helper: Allocate a multi-segment mbuf for jumbo frames
 * Returns the head mbuf with chained segments, or NULL on failure
 */
static struct rte_mbuf *
alloc_jumbo_mbuf(uint32_t pkt_len, uint8_t fill_byte)
{
	struct rte_mbuf *head = NULL;
	struct rte_mbuf **prev = &head;
	uint32_t remaining = pkt_len;
	uint16_t nb_segs = 0;

	while (remaining > 0) {
		struct rte_mbuf *seg = rte_pktmbuf_alloc(mp);
		uint16_t seg_size;

		if (seg == NULL) {
			rte_pktmbuf_free(head);
			return NULL;
		}

		seg_size = RTE_MIN(remaining, rte_pktmbuf_tailroom(seg));
		seg->data_len = seg_size;

		/* Fill segment with pattern */
		memset(rte_pktmbuf_mtod(seg, void *), fill_byte, seg_size);

		*prev = seg;
		prev = &seg->next;
		remaining -= seg_size;
		nb_segs++;
	}

	if (head != NULL) {
		head->pkt_len = pkt_len;
		head->nb_segs = nb_segs;
	}

	return head;
}

/*
 * Helper: Allocate a multi-segment mbuf with controlled segment size.
 *
 * Unlike alloc_jumbo_mbuf which fills segments to tailroom capacity,
 * this limits each segment to seg_size bytes, guaranteeing that the
 * resulting mbuf chain has multiple segments even for moderate pkt_len.
 */
static struct rte_mbuf *
alloc_multiseg_mbuf(uint32_t pkt_len, uint16_t seg_size, uint8_t fill_byte)
{
	struct rte_mbuf *head = NULL;
	struct rte_mbuf **prev = &head;
	uint32_t remaining = pkt_len;
	uint16_t nb_segs = 0;

	while (remaining > 0) {
		struct rte_mbuf *seg = rte_pktmbuf_alloc(mp);
		uint16_t this_len;

		if (seg == NULL) {
			rte_pktmbuf_free(head);
			return NULL;
		}

		this_len = RTE_MIN(remaining, seg_size);
		this_len = RTE_MIN(this_len, rte_pktmbuf_tailroom(seg));
		seg->data_len = this_len;

		memset(rte_pktmbuf_mtod(seg, void *), fill_byte, this_len);

		*prev = seg;
		prev = &seg->next;
		remaining -= this_len;
		nb_segs++;
	}

	if (head != NULL) {
		head->pkt_len = pkt_len;
		head->nb_segs = nb_segs;
	}

	return head;
}

/*
 * Helper: Receive packets from port (no retry needed for file-based RX)
 */
static int
receive_packets(uint16_t port, struct rte_mbuf **mbufs,
		unsigned int max_pkts, unsigned int *received)
{
	unsigned int total = 0;

	while (total < max_pkts) {
		uint16_t nb_rx = rte_eth_rx_burst(port, 0, &mbufs[total], max_pkts - total);
		if (nb_rx == 0)
			break;
		total += nb_rx;
	}
	*received = total;
	return 0;
}

/*
 * Helper: Verify mbuf contains expected test packet
 */
static int
verify_packet(struct rte_mbuf *mbuf)
{
	TEST_ASSERT_EQUAL(rte_pktmbuf_data_len(mbuf), sizeof(test_packet),
			  "Packet length mismatch");
	TEST_ASSERT_BUFFERS_ARE_EQUAL(rte_pktmbuf_mtod(mbuf, void *),
				      test_packet, sizeof(test_packet),
				      "Packet data mismatch");
	return 0;
}

/*
 * Helper: Check if interface supports Ethernet (DLT_EN10MB)
 *
 * The pcap PMD only works with Ethernet interfaces. On FreeBSD/macOS,
 * the loopback interface uses DLT_NULL which is incompatible.
 */
static int
iface_is_ethernet(const char *name)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t *pcap;
	int datalink;

	pcap = pcap_open_live(name, 256, 0, 0, errbuf);
	if (pcap == NULL)
		return 0;

	datalink = pcap_datalink(pcap);
	pcap_close(pcap);

	return datalink == DLT_EN10MB;
}

/* These tests transmit frames. Never fall back to an arbitrary host NIC. */
static const char *
find_test_iface(bool toggle_link)
{
	static char iface_name[256];
	const char *requested = getenv("DPDK_TEST_PCAP_IFACE");
	pcap_if_t *alldevs, *dev;
	char errbuf[PCAP_ERRBUF_SIZE];

	if (pcap_findalldevs(&alldevs, errbuf) != 0) {
		printf("pcap_findalldevs failed: %s\n", errbuf);
		return NULL;
	}

	if (alldevs == NULL)
		return NULL;
	iface_name[0] = '\0';
	for (dev = alldevs; dev != NULL; dev = dev->next) {
		bool dedicated;

		if (dev->name == NULL || strlen(dev->name) >= sizeof(iface_name))
			continue;
		if (requested != NULL && strcmp(dev->name, requested) != 0)
			continue;
		dedicated = strcmp(dev->name, "dummy0") == 0 || strcmp(dev->name, "disc0") == 0;
		if (toggle_link && !dedicated)
			continue;
		if (requested == NULL && !dedicated && (dev->flags & PCAP_IF_LOOPBACK) == 0)
			continue;
		if (!iface_is_ethernet(dev->name))
			continue;
		strlcpy(iface_name, dev->name, sizeof(iface_name));
		if (requested != NULL || (dev->flags & PCAP_IF_LOOPBACK) != 0)
			break;
	}

	pcap_freealldevs(alldevs);
	return iface_name[0] != '\0' ? iface_name : NULL;
}

/* A bad stream list must fail before opening any output file. */
static int
test_invalid_streams(void)
{
	const char *name = "net_pcap_bad_streams";
	const char * const tails[] = {
		",tx_pcap",
		",tx_pcap=",
		",rx_iface_in=pcap-invalid",
		",tx_iface=pcap-invalid",
		",iface=pcap-invalid,iface=pcap-invalid",
	};
	char input[PATH_MAX], output[PATH_MAX];
	char args[8192];
	unsigned int failures = 0;
	int ret = TEST_FAILED;
	int len;

	TEST_ASSERT_SUCCESS(create_temp_path(input, sizeof(input), "pcap_src"),
			"Cannot create input");
	if (create_temp_path(output, sizeof(output), "pcap_dst") != 0) {
		remove_temp_file(input);
		return TEST_FAILED;
	}
	if (create_test_pcap(input, 1) != 0)
		goto out;
	for (unsigned int i = 0; i < RTE_DIM(tails) + 2; i++) {
		if (create_test_pcap(output, 1) != 0)
			goto out;
		len = snprintf(args, sizeof(args), "rx_pcap=%s,tx_pcap=%s", input, output);
		if (len < 0 || len >= (int)sizeof(args))
			goto out;
		if (i < RTE_DIM(tails)) {
			if (strlcat(args, tails[i], sizeof(args)) >= sizeof(args))
				goto out;
		} else if (i == RTE_DIM(tails)) {
			int n = snprintf(args + len, sizeof(args) - len, ",tx_pcap=%0*d",
					PATH_MAX, 0);

			if (n < 0 || (size_t)n >= sizeof(args) - len)
				goto out;
		} else {
			/* With an explicit Rx queue, a 17th Tx stream used to fail late. */
			for (unsigned int j = 0; j < 16; j++)
				if (strlcat(args, ",tx_pcap=", sizeof(args)) >= sizeof(args) ||
						strlcat(args, output, sizeof(args)) >= sizeof(args))
					goto out;
		}
		if (rte_vdev_init(name, args) == 0) {
			rte_vdev_uninit(name);
			printf("Accepted invalid stream list %u\n", i);
			failures++;
		}
		if (count_pcap_packets(output) != 1) {
			printf("Invalid stream list %u truncated output\n", i);
			failures++;
		}
	}
	if (failures == 0)
		ret = TEST_SUCCESS;
out:
	remove_temp_file(output);
	remove_temp_file(input);
	TEST_ASSERT_SUCCESS(ret, "Invalid pcap stream handling failed");
	return TEST_SUCCESS;
}

/*
 * Test: Transmit packets to pcap file
 */
static int
test_tx_to_file(void)
{
	struct rte_mbuf *mbufs[NUM_PACKETS];
	char devargs[256];
	uint16_t port_id;
	int nb_tx, pkt_count;
	int ret;

	printf("Testing TX to pcap file\n");

	TEST_ASSERT(create_temp_path(tx_pcap_path, sizeof(tx_pcap_path),
				     "pcap_tx") == 0,
		    "Failed to create temp file path");

	ret = snprintf(devargs, sizeof(devargs), "tx_pcap=%s", tx_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_tx", devargs, &port_id) == 0,
		    "Failed to create TX vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup TX port");
	TEST_ASSERT(alloc_test_mbufs(mbufs, NUM_PACKETS) == 0,
		    "Failed to allocate mbufs");

	nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, NUM_PACKETS);
	TEST_ASSERT_EQUAL(nb_tx, NUM_PACKETS,
			  "TX burst failed: sent %d/%d", nb_tx, NUM_PACKETS);

	cleanup_pcap_vdev("net_pcap_tx", port_id);

	pkt_count = count_pcap_packets(tx_pcap_path);
	TEST_ASSERT_EQUAL(pkt_count, NUM_PACKETS,
			  "Pcap file has %d packets, expected %d",
			  pkt_count, NUM_PACKETS);

	printf("TX to file PASSED: %d packets written\n", NUM_PACKETS);
	return TEST_SUCCESS;
}

static void
make_vlan_packet(uint8_t *tagged)
{
	const unsigned int offset = 2 * RTE_ETHER_ADDR_LEN;
	const uint8_t tag[] = { 0x81, 0, 0, 42 };

	memcpy(tagged, test_packet, offset);
	memcpy(tagged + offset, tag, sizeof(tag));
	memcpy(tagged + offset + sizeof(tag), test_packet + offset, sizeof(test_packet) - offset);
}

/* A clone's pool need not have room for packet data. */
static int
test_vlan_insert_clone(void)
{
	const char *name = "net_pcap_clone";
	const unsigned int available = rte_mempool_avail_count(mp);
	struct rte_eth_conf conf = { .txmode.offloads = RTE_ETH_TX_OFFLOAD_VLAN_INSERT };
	uint8_t tagged[sizeof(test_packet) + RTE_VLAN_HLEN];
	struct rte_mbuf *original, *clone;
	struct rte_mempool *headers;
	struct rte_eth_stats stats;
	char path[PATH_MAX], args[512];
	uint16_t port_id;
	int len;
	int ret = TEST_FAILED;

	TEST_ASSERT_SUCCESS(create_temp_path(path, sizeof(path), "pcap_clone"),
			"Cannot create VLAN capture");
	headers = rte_pktmbuf_pool_create("pcap_clones", 8, 0, 0, 0, rte_socket_id());
	if (headers == NULL)
		goto out;
	len = snprintf(args, sizeof(args), "tx_pcap=%s", path);
	if (len < 0 || len >= (int)sizeof(args) || create_pcap_vdev(name, args, &port_id) != 0)
		goto out;
	if (setup_pcap_port_conf(port_id, &conf) != 0 || alloc_test_mbufs(&original, 1) != 0)
		goto close;
	clone = rte_pktmbuf_clone(original, headers);
	if (clone == NULL)
		goto free_original;
	clone->ol_flags |= RTE_MBUF_F_TX_VLAN;
	clone->vlan_tci = 42;
	if (rte_eth_tx_burst(port_id, 0, &clone, 1) == 0) {
		rte_pktmbuf_free(clone);
		goto free_original;
	}
	if (rte_eth_stats_get(port_id, &stats) == 0 && stats.opackets == 1 &&
			stats.oerrors == 0 && stats.obytes == sizeof(tagged) &&
			original->pkt_len == sizeof(test_packet) &&
			memcmp(rte_pktmbuf_mtod(original, void *), test_packet,
				sizeof(test_packet)) == 0 && rte_mempool_full(headers))
		ret = TEST_SUCCESS;
free_original:
	rte_pktmbuf_free(original);
close:
	cleanup_pcap_vdev(name, port_id);
	if (ret == TEST_SUCCESS) {
		char errbuf[PCAP_ERRBUF_SIZE];
		struct pcap_pkthdr *hdr;
		const u_char *data;
		pcap_t *pc = pcap_open_offline(path, errbuf);

		make_vlan_packet(tagged);
		if (pc == NULL || pcap_next_ex(pc, &hdr, &data) != 1 ||
				hdr->caplen != sizeof(tagged) || hdr->len != sizeof(tagged) ||
				memcmp(data, tagged, sizeof(tagged)) != 0 ||
				pcap_next_ex(pc, &hdr, &data) != PCAP_ERROR_BREAK)
			ret = TEST_FAILED;
		if (pc != NULL)
			pcap_close(pc);
	}
out:
	rte_mempool_free(headers);
	remove_temp_file(path);
	TEST_ASSERT_EQUAL(rte_mempool_avail_count(mp), available, "VLAN insertion leaked mbufs");
	TEST_ASSERT_SUCCESS(ret, "VLAN insertion on a cloned packet failed");
	return TEST_SUCCESS;
}

#ifndef RTE_EXEC_ENV_WINDOWS
/* Close the reader after probe to force a write error on a valid dumper. */
static int
test_tx_write_error(void)
{
	struct sigaction ignore = { .sa_handler = SIG_IGN }, previous;
	char dir[] = "/tmp/pcap_write_XXXXXX";
	char path[sizeof(dir) + sizeof("/out")];
	char args[sizeof(path) + sizeof("tx_pcap=")];
	const char *name = "net_pcap_write_error";
	unsigned int available = rte_mempool_avail_count(mp);
	struct rte_eth_stats stats;
	struct rte_mbuf *mbufs[2];
	uint16_t port_id;
	int ret = -1;
	int reader;

	TEST_ASSERT_NOT_NULL(mkdtemp(dir), "Cannot create FIFO directory");
	snprintf(path, sizeof(path), "%s/out", dir);
	snprintf(args, sizeof(args), "tx_pcap=%s", path);
	if (mkfifo(path, 0600) != 0)
		goto remove_dir;
	reader = open(path, O_RDONLY | O_NONBLOCK);
	if (reader < 0)
		goto remove_fifo;
	sigemptyset(&ignore.sa_mask);
	if (sigaction(SIGPIPE, &ignore, &previous) != 0)
		goto close_reader;
	if (create_pcap_vdev(name, args, &port_id) != 0)
		goto restore;
	if (setup_pcap_port(port_id) != 0 || alloc_test_mbufs(mbufs, 2) != 0)
		goto cleanup;

	close(reader);
	reader = -1;
	for (unsigned int i = 0; i < RTE_DIM(mbufs); i++) {
		if (rte_eth_tx_burst(port_id, 0, &mbufs[i], 1) == 0)
			rte_pktmbuf_free(mbufs[i]);
	}
	ret = rte_eth_stats_get(port_id, &stats);
cleanup:
	cleanup_pcap_vdev(name, port_id);
restore:
	if (sigaction(SIGPIPE, &previous, NULL) != 0)
		ret = -1;
close_reader:
	if (reader >= 0)
		close(reader);
remove_fifo:
	unlink(path);
remove_dir:
	rmdir(dir);
	TEST_ASSERT_SUCCESS(ret, "Cannot exercise Tx write error");
	TEST_ASSERT_EQUAL(rte_mempool_avail_count(mp), available, "Failed Tx leaked mbufs");
	TEST_ASSERT_EQUAL(stats.opackets, 0, "Failed writes counted as packets");
	TEST_ASSERT_EQUAL(stats.obytes, 0, "Failed writes counted as bytes");
	TEST_ASSERT_EQUAL(stats.oerrors, 2, "Missing Tx errors");
	return TEST_SUCCESS;
}
#endif

/*
 * Test: Receive packets from pcap file
 * Uses output from TX test as input
 */
static int
test_rx_from_file(void)
{
	struct rte_mbuf *mbufs[NUM_PACKETS];
	char devargs[256];
	uint16_t port_id;
	unsigned int received, i;
	int ret;

	printf("Testing RX from pcap file\n");

	/* Create input file if TX test didn't run */
	if (access(tx_pcap_path, F_OK) != 0) {
		TEST_ASSERT(create_temp_path(tx_pcap_path, sizeof(tx_pcap_path),
					     "pcap_rx_input") == 0,
			    "Failed to create temp path");
		TEST_ASSERT(create_test_pcap(tx_pcap_path, NUM_PACKETS) == 0,
			    "Failed to create input pcap");
	}

	ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s", tx_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_rx", devargs, &port_id) == 0,
		    "Failed to create RX vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup RX port");

	receive_packets(port_id, mbufs, NUM_PACKETS, &received);
	TEST_ASSERT_EQUAL(received, NUM_PACKETS,
			  "Received %u packets, expected %d",
			  received, NUM_PACKETS);

	for (i = 0; i < received; i++) {
		TEST_ASSERT(verify_packet(mbufs[i]) == 0,
			    "Packet %u verification failed", i);
	}
	rte_pktmbuf_free_bulk(mbufs, received);

	cleanup_pcap_vdev("net_pcap_rx", port_id);

	printf("RX from file PASSED: %u packets verified\n", received);
	return TEST_SUCCESS;
}

/* A failed Rx reopen must not leave the earlier Tx stream open for retry. */
static int
test_restart_failure(void)
{
	const char *name = "net_pcap_restart";
	char rx[PATH_MAX], tx[PATH_MAX];
	char args[sizeof(rx) + sizeof(tx) + sizeof("rx_pcap=,tx_pcap=")];
	uint16_t port_id;
	FILE *file;
	int count = -1;

	TEST_ASSERT_SUCCESS(create_temp_path(rx, sizeof(rx), "pcap_retry_rx"),
			"Cannot create Rx file");
	if (create_temp_path(tx, sizeof(tx), "pcap_retry_tx") != 0)
		goto remove_rx;
	if (create_test_pcap(rx, 1) != 0)
		goto remove_files;
	snprintf(args, sizeof(args), "rx_pcap=%s,tx_pcap=%s", rx, tx);
	if (create_pcap_vdev(name, args, &port_id) != 0)
		goto remove_files;
	if (setup_pcap_port(port_id) != 0 || rte_eth_dev_stop(port_id) != 0)
		goto cleanup;

	/* Truncate the input so that start fails after opening the output. */
	file = fopen(rx, "wb");
	if (file == NULL || fclose(file) != 0 || rte_eth_dev_start(port_id) == 0)
		goto cleanup;

	/* A fresh dumper must replace this marker even if no packets are sent. */
	if (create_test_pcap(rx, 1) != 0 || create_test_pcap(tx, 1) != 0 ||
			rte_eth_dev_start(port_id) != 0 || rte_eth_dev_stop(port_id) != 0)
		goto cleanup;
	count = count_pcap_packets(tx);
cleanup:
	cleanup_pcap_vdev(name, port_id);
remove_files:
	remove_temp_file(tx);
remove_rx:
	remove_temp_file(rx);
	TEST_ASSERT(count >= 0, "Cannot exercise recovery from failed restart");
	TEST_ASSERT_EQUAL(count, 0, "Tx file was not reopened on retry");
	return TEST_SUCCESS;
}

/*
 * Test: TX with varied packet sizes using packet_burst_generator
 */
static int
test_tx_varied_sizes(void)
{
	static const uint16_t test_sizes[] = {
		PKT_SIZE_MIN, PKT_SIZE_SMALL, 200
	};
	char tx_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	unsigned int i;
	int ret;

	printf("Testing TX with varied packet sizes\n");

	TEST_ASSERT(create_temp_path(tx_path, sizeof(tx_path),
				     "pcap_tx_varied") == 0,
		    "Failed to create temp file path");

	ret = snprintf(devargs, sizeof(devargs), "tx_pcap=%s", tx_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_tx_var", devargs, &port_id) == 0,
		    "Failed to create TX vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup TX port");

	unsigned int total_tx = 0;

	for (i = 0; i < RTE_DIM(test_sizes); i++) {
		struct rte_mbuf *mbufs[MAX_PKT_BURST];
		int nb_pkt, nb_tx;

		nb_pkt = generate_test_packets(mp, mbufs, MAX_PKT_BURST,
					       test_sizes[i]);
		TEST_ASSERT(nb_pkt > 0,
			    "Failed to generate packets of size %u",
			    test_sizes[i]);

		nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, nb_pkt);
		if (nb_tx < nb_pkt)
			rte_pktmbuf_free_bulk(&mbufs[nb_tx], nb_pkt - nb_tx);

		printf("  Size %u: generated %d, transmitted %d\n",
		       test_sizes[i], nb_pkt, nb_tx);
		TEST_ASSERT(nb_tx > 0, "Failed to TX packets of size %u",
			    test_sizes[i]);
		total_tx += nb_tx;
	}

	cleanup_pcap_vdev("net_pcap_tx_var", port_id);

	/* Read back pcap file and verify packet sizes match what was sent */
	{
		uint16_t sizes[MAX_PKT_BURST * RTE_DIM(test_sizes)];
		int pkt_count;
		unsigned int idx = 0;

		pkt_count = get_pcap_packet_sizes(tx_path, sizes,
						  RTE_DIM(sizes));
		TEST_ASSERT_EQUAL((unsigned int)pkt_count, total_tx,
				  "Pcap has %d packets, expected %u",
				  pkt_count, total_tx);

		for (i = 0; i < RTE_DIM(test_sizes); i++) {
			unsigned int j;
			/* Each size produced MAX_PKT_BURST (or fewer) packets */
			for (j = 0; j < MAX_PKT_BURST && idx < (unsigned int)pkt_count; j++, idx++) {
				TEST_ASSERT_EQUAL(sizes[idx], test_sizes[i],
						  "Packet %u: size %u, expected %u",
						  idx, sizes[idx], test_sizes[i]);
			}
		}
	}

	remove_temp_file(tx_path);

	printf("TX varied sizes PASSED: %u packets verified\n", total_tx);
	return TEST_SUCCESS;
}

/*
 * Test: RX with varied packet sizes
 */
static int
test_rx_varied_sizes(void)
{
	static const uint16_t expected_sizes[] = {
		PKT_SIZE_MIN, PKT_SIZE_SMALL, PKT_SIZE_MEDIUM,
		PKT_SIZE_LARGE, PKT_SIZE_MTU
	};
	struct rte_mbuf *mbufs[NUM_PACKETS];
	uint16_t rx_sizes[NUM_PACKETS];
	char varied_pcap_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	unsigned int received, i;
	int ret;

	printf("Testing RX with varied packet sizes\n");

	TEST_ASSERT(create_temp_path(varied_pcap_path, sizeof(varied_pcap_path),
				     "pcap_varied") == 0,
		    "Failed to create temp path");
	TEST_ASSERT(create_varied_pcap(varied_pcap_path, NUM_PACKETS) == 0,
		    "Failed to create varied pcap");

	ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s", varied_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_var", devargs, &port_id) == 0,
		    "Failed to create varied RX vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup varied RX port");

	receive_packets(port_id, mbufs, NUM_PACKETS, &received);
	TEST_ASSERT_EQUAL(received, NUM_PACKETS,
			  "Received %u packets, expected %d",
			  received, NUM_PACKETS);

	/* Verify packet sizes match expected pattern */
	for (i = 0; i < received; i++) {
		uint16_t expected = expected_sizes[i % RTE_DIM(expected_sizes)];
		rx_sizes[i] = rte_pktmbuf_pkt_len(mbufs[i]);
		TEST_ASSERT_EQUAL(rx_sizes[i], expected,
				  "Packet %u: size %u, expected %u",
				  i, rx_sizes[i], expected);
	}

	rte_pktmbuf_free_bulk(mbufs, received);
	cleanup_pcap_vdev("net_pcap_var", port_id);
	remove_temp_file(varied_pcap_path);

	printf("RX varied sizes PASSED: %u packets with correct sizes\n", received);
	return TEST_SUCCESS;
}

/*
 * Test: Failed preload, retry, and reconfiguration of a replay queue.
 */
static int
test_infinite_rx_setup(void)
{
	const unsigned int available = rte_mempool_avail_count(mp);
	struct rte_eth_conf conf = {0};
	char path[PATH_MAX], args[512];
	struct rte_mbuf *pkt;
	uint16_t port_id;
	int ret;

	TEST_ASSERT_SUCCESS(create_temp_path(path, sizeof(path), "pcap_replay"),
			"Failed to create temp path");
	TEST_ASSERT_SUCCESS(create_test_pcap(path, available + 1), "Failed to create pcap");
	ret = snprintf(args, sizeof(args), "rx_pcap=%s,infinite_rx=1", path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(args), "devargs truncated");
	TEST_ASSERT_SUCCESS(create_pcap_vdev("net_pcap_replay", args, &port_id),
			"Failed to create replay device");
	TEST_ASSERT_SUCCESS(rte_eth_dev_configure(port_id, 1, 0, &conf), "Configure failed");
	ret = rte_eth_rx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL, mp);
	TEST_ASSERT_FAIL(ret, "Insufficient mbufs should fail queue setup");
	TEST_ASSERT_FAIL(rte_eth_rx_queue_is_valid(port_id, 0), "Failed queue still configured");
	TEST_ASSERT_EQUAL(rte_mempool_avail_count(mp), available, "Failed preload leaked mbufs");

	TEST_ASSERT_SUCCESS(create_test_pcap(path, 0), "Failed to create empty pcap");
	ret = rte_eth_rx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL, mp);
	TEST_ASSERT_FAIL(ret, "An empty file cannot be replayed");
	TEST_ASSERT_FAIL(rte_eth_rx_queue_is_valid(port_id, 0), "Empty queue still configured");

	/* Replace the input, retry setup, then reconfigure the stopped queue. */
	TEST_ASSERT_SUCCESS(create_test_pcap(path, NUM_PACKETS), "Failed to replace pcap");
	for (unsigned int i = 0; i < 2; ++i) {
		TEST_ASSERT_SUCCESS(rte_eth_rx_queue_setup(port_id, 0, RING_SIZE, SOCKET0,
				NULL, mp), "Failed to set up replay queue, iteration %u", i);
		TEST_ASSERT_EQUAL(rte_mempool_avail_count(mp), available - NUM_PACKETS,
				"Wrong number of replay mbufs, iteration %u", i);
		TEST_ASSERT_SUCCESS(rte_eth_dev_start(port_id), "Failed to start replay");
		TEST_ASSERT_EQUAL(rte_eth_rx_burst(port_id, 0, &pkt, 1), 1, "No replay packet");
		rte_pktmbuf_free(pkt);
		TEST_ASSERT_SUCCESS(rte_eth_dev_stop(port_id), "Failed to stop replay");
	}
	TEST_ASSERT_SUCCESS(rte_vdev_uninit("net_pcap_replay"), "Failed to remove replay device");
	remove_temp_file(path);
	TEST_ASSERT_EQUAL(rte_mempool_avail_count(mp), available, "Replay leaked mbufs");
	return TEST_SUCCESS;
}

/* A snaplen-truncated tag must be left alone, even with stripping enabled. */
static int
check_vlan_strip(const char *path, bool replay)
{
	const char *name = "net_pcap_strip";
	struct rte_eth_conf conf = { .rxmode.offloads = RTE_ETH_RX_OFFLOAD_VLAN_STRIP };
	const uint32_t tagged_len = sizeof(test_packet) + RTE_VLAN_HLEN;
	const uint32_t short_len = RTE_ETHER_HDR_LEN;
	struct rte_eth_stats stats;
	uint16_t port_id;
	char args[512];
	int ret;

	ret = snprintf(args, sizeof(args), "rx_pcap=%s,infinite_rx=%u", path, replay ? 1U : 0U);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(args), "devargs truncated");
	TEST_ASSERT_SUCCESS(create_pcap_vdev(name, args, &port_id), "Cannot open VLAN input");
	ret = setup_pcap_port_conf(port_id, &conf);
	if (ret != 0)
		goto out;

	for (unsigned int i = 0; i < 4; i++) {
		struct rte_mbuf *m;
		bool strip = i != 1;
		bool stripped = strip && i != 3;
		uint32_t len = i == 3 ? short_len : tagged_len;

		if (rte_eth_dev_set_vlan_offload(port_id,
				strip ? RTE_ETH_VLAN_STRIP_OFFLOAD : 0) != 0 ||
				rte_eth_rx_burst(port_id, 0, &m, 1) != 1) {
			ret = TEST_FAILED;
			goto out;
		}
		if (stripped)
			len -= RTE_VLAN_HLEN;
		if (m->pkt_len != len ||
				!!(m->ol_flags & RTE_MBUF_F_RX_VLAN_STRIPPED) != stripped ||
				(stripped && (m->vlan_tci != 42 ||
				memcmp(rte_pktmbuf_mtod(m, void *), test_packet, len) != 0))) {
			printf("Unexpected VLAN strip at packet %u (replay=%d)\n", i, replay);
			ret = TEST_FAILED;
		}
		rte_pktmbuf_free(m);
	}
	if (rte_eth_stats_get(port_id, &stats) != 0)
		ret = TEST_FAILED;
	else if (stats.ibytes != 3 * tagged_len + short_len) {
		printf("VLAN bytes: got %" PRIu64 ", expected %u (replay=%d)\n",
				stats.ibytes, 3 * tagged_len + short_len, replay);
		ret = TEST_FAILED;
	}
out:
	cleanup_pcap_vdev(name, port_id);
	return ret;
}

static int
test_vlan_strip(void)
{
	uint8_t tagged[sizeof(test_packet) + RTE_VLAN_HLEN];
	struct pcap_pkthdr hdr = { .caplen = sizeof(tagged), .len = sizeof(tagged) };
	pcap_dumper_t *dumper;
	char path[PATH_MAX];
	pcap_t *pc;
	int ret;

	TEST_ASSERT_SUCCESS(create_temp_path(path, sizeof(path), "pcap_strip"),
			"Cannot create VLAN capture");
	pc = pcap_open_dead(DLT_EN10MB, PCAP_SNAPLEN);
	dumper = pc == NULL ? NULL : pcap_dump_open(pc, path);
	if (dumper == NULL) {
		if (pc != NULL)
			pcap_close(pc);
		remove_temp_file(path);
		return TEST_FAILED;
	}
	make_vlan_packet(tagged);
	for (unsigned int i = 0; i < 3; i++)
		pcap_dump((u_char *)dumper, &hdr, tagged);
	hdr.caplen = RTE_ETHER_HDR_LEN;
	pcap_dump((u_char *)dumper, &hdr, tagged);
	pcap_dump_close(dumper);
	pcap_close(pc);

	ret = check_vlan_strip(path, false);
	ret |= check_vlan_strip(path, true);
	remove_temp_file(path);
	TEST_ASSERT_SUCCESS(ret, "VLAN strip or byte accounting failed");
	return TEST_SUCCESS;
}

/* A full-size VLAN packet has to fit before the driver can strip the tag. */
static int
check_vlan_rx_room(uint16_t port_id, struct rte_mempool *pool, bool scatter, bool strip)
{
	const uint16_t frame_len = RTE_ETHER_MAX_VLAN_FRAME_LEN - RTE_ETHER_CRC_LEN;
	struct rte_eth_conf conf = { .rxmode.mtu = RTE_ETHER_MTU };
	struct rte_eth_rxq_info info;
	struct rte_eth_stats stats;
	struct rte_mbuf *m;

	if (strip)
		conf.rxmode.offloads = RTE_ETH_RX_OFFLOAD_VLAN_STRIP;
	if (scatter) {
		int ret;

		TEST_ASSERT_SUCCESS(rte_eth_dev_configure(port_id, 1, 0, &conf), "Configure failed");
		ret = rte_eth_rx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL, pool);
		TEST_ASSERT_EQUAL(ret, -EINVAL, "Accepted a pool with no room for the tag");
		TEST_ASSERT_FAIL(rte_eth_rx_queue_is_valid(port_id, 0), "Queue remained valid");
		conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_SCATTER;
	}
	TEST_ASSERT_SUCCESS(rte_eth_dev_configure(port_id, 1, 0, &conf), "Configure failed");
	TEST_ASSERT_SUCCESS(rte_eth_rx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL, pool),
			"Queue setup failed");
	TEST_ASSERT_SUCCESS(rte_eth_rx_queue_info_get(port_id, 0, &info), "Cannot read Rx queue");
	TEST_ASSERT_EQUAL(info.scattered_rx, scatter, "Wrong scatter mode");
	TEST_ASSERT_SUCCESS(rte_eth_dev_start(port_id), "Cannot start VLAN input");
	TEST_ASSERT_EQUAL(rte_eth_rx_burst(port_id, 0, &m, 1), 1, "Missing VLAN packet");
	bool valid = m->pkt_len == frame_len - (strip ? RTE_VLAN_HLEN : 0U) &&
			m->nb_segs == (scatter ? 2 : 1) &&
			!!(m->ol_flags & RTE_MBUF_F_RX_VLAN_STRIPPED) == strip;

	rte_pktmbuf_free(m);
	TEST_ASSERT(valid, "Incorrect VLAN packet length, segment count or strip flag");
	TEST_ASSERT_SUCCESS(rte_eth_stats_get(port_id, &stats), "Cannot get VLAN statistics");
	TEST_ASSERT(stats.ierrors == 0 && stats.ibytes == frame_len, "Wrong VLAN counters");
	return TEST_SUCCESS;
}

static int
test_vlan_rx_room(void)
{
	const char *name = "net_pcap_vlan_room";
	uint8_t tagged[RTE_ETHER_MAX_VLAN_FRAME_LEN - RTE_ETHER_CRC_LEN] = {0};
	struct pcap_pkthdr hdr = { .caplen = sizeof(tagged), .len = sizeof(tagged) };
	char path[PATH_MAX], args[PATH_MAX + 16];
	pcap_dumper_t *dumper;
	pcap_t *pc;
	uint16_t port_id;
	int ret = TEST_FAILED;

	TEST_ASSERT_SUCCESS(create_temp_path(path, sizeof(path), "pcap_vlan_room"),
			"Cannot create VLAN capture");
	pc = pcap_open_dead(DLT_EN10MB, PCAP_SNAPLEN);
	if (pc == NULL)
		goto out;
	dumper = pcap_dump_open(pc, path);
	if (dumper == NULL) {
		pcap_close(pc);
		goto out;
	}
	make_vlan_packet(tagged);
	pcap_dump((u_char *)dumper, &hdr, tagged);
	pcap_dump_close(dumper);
	pcap_close(pc);

	snprintf(args, sizeof(args), "rx_pcap=%s", path);
	for (unsigned int i = 0; i < 2; i++) {
		uint16_t room = sizeof(tagged) - i * RTE_VLAN_HLEN;
		struct rte_mempool *pool = rte_pktmbuf_pool_create("pcap_vlan_room", 7, 0, 0,
				RTE_PKTMBUF_HEADROOM + room, rte_socket_id());

		if (pool == NULL) {
			ret = TEST_FAILED;
			goto out;
		}
		for (unsigned int strip = 0; strip < 2; strip++) {
			ret = create_pcap_vdev(name, args, &port_id);
			if (ret != 0)
				break;
			ret = check_vlan_rx_room(port_id, pool, i != 0, strip != 0);
			cleanup_pcap_vdev(name, port_id);
			if (ret != 0)
				break;
		}
		if (!rte_mempool_full(pool))
			ret = TEST_FAILED;
		rte_mempool_free(pool);
		if (ret != 0)
			break;
	}
out:
	remove_temp_file(path);
	TEST_ASSERT_SUCCESS(ret, "VLAN receive buffer test failed");
	return TEST_SUCCESS;
}

/* Test: Infinite RX mode - loops through pcap file continuously. */
static int
test_infinite_rx(void)
{
	struct rte_mbuf *mbufs[MAX_PKT_BURST];
	char infinite_pcap_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	unsigned int total_rx = 0;
	int iter, attempts;
	int ret;

	printf("Testing infinite RX mode\n");

	TEST_ASSERT(create_temp_path(infinite_pcap_path, sizeof(infinite_pcap_path),
				     "pcap_inf") == 0,
		    "Failed to create temp path");
	TEST_ASSERT(create_test_pcap(infinite_pcap_path, NUM_PACKETS) == 0,
		    "Failed to create input pcap");

	ret = snprintf(devargs, sizeof(devargs),
		       "rx_pcap=%s,infinite_rx=1", infinite_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_inf", devargs, &port_id) == 0,
		    "Failed to create infinite RX vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup infinite RX port");

	/* Read more packets than file contains to verify looping */
	for (iter = 0; iter < 3 && total_rx < NUM_PACKETS * 2; iter++) {
		for (attempts = 0; attempts < 100 && total_rx < NUM_PACKETS * 2;
		     attempts++) {
			uint16_t nb_rx = rte_eth_rx_burst(port_id, 0, mbufs,
							  MAX_PKT_BURST);
			if (nb_rx > 0)
				rte_pktmbuf_free_bulk(mbufs, nb_rx);
			total_rx += nb_rx;
			if (nb_rx == 0)
				rte_delay_us_sleep(100);
		}
	}

	cleanup_pcap_vdev("net_pcap_inf", port_id);
	remove_temp_file(infinite_pcap_path);

	TEST_ASSERT(total_rx >= NUM_PACKETS * 2,
		    "Infinite RX: got %u packets, need >= %d",
		    total_rx, NUM_PACKETS * 2);

	printf("Infinite RX PASSED: %u packets (file has %d)\n",
	       total_rx, NUM_PACKETS);
	return TEST_SUCCESS;
}

/*
 * Test: TX drop mode - packets dropped when no tx_pcap specified
 */
static int
test_tx_drop(void)
{
	struct rte_mbuf *mbufs[NUM_PACKETS];
	struct rte_eth_stats stats;
	char rx_pcap_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	int nb_tx;
	int ret;

	printf("Testing TX drop mode\n");

	TEST_ASSERT(create_temp_path(rx_pcap_path, sizeof(rx_pcap_path), "pcap_drop") == 0,
		    "Failed to create temp path");
	TEST_ASSERT(create_test_pcap(rx_pcap_path, NUM_PACKETS) == 0,
		    "Failed to create input pcap");

	/* Only rx_pcap - TX should silently drop */
	ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s", rx_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_drop", devargs, &port_id) == 0,
		    "Failed to create drop vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup drop port");
	TEST_ASSERT(alloc_test_mbufs(mbufs, NUM_PACKETS) == 0,
		    "Failed to allocate mbufs");

	TEST_ASSERT(rte_eth_stats_reset(port_id) == 0,
		    "Failed to reset stats");
	nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, NUM_PACKETS);

	/* Packets should be accepted even in drop mode */
	TEST_ASSERT_EQUAL(nb_tx, NUM_PACKETS,
			  "Drop mode TX: %d/%u accepted",
			  nb_tx, NUM_PACKETS);

	TEST_ASSERT(rte_eth_stats_get(port_id, &stats) == 0,
		    "Failed to get stats");
	cleanup_pcap_vdev("net_pcap_drop", port_id);
	remove_temp_file(rx_pcap_path);

	printf("TX drop PASSED: %d packets dropped, opackets=%" PRIu64"\n",
	       nb_tx, stats.opackets);
	return TEST_SUCCESS;
}

/*
 * Test: Statistics accuracy and reset
 */
static int
test_stats(void)
{
	static const char *const names[] = {
		"rx_q0_packets", "rx_q0_bytes", "tx_q0_packets", "tx_q0_bytes",
	};
	uint64_t ids[RTE_DIM(names)], values[RTE_DIM(names)];
	struct rte_mbuf *mbufs[NUM_PACKETS];
	struct rte_eth_stats stats;
	char rx_pcap_path[PATH_MAX];
	char devargs[256];
	char stats_tx_path[PATH_MAX];
	uint16_t port_id;
	unsigned int received;
	int nb_tx;
	int ret;

	printf("Testing statistics accuracy\n");

	TEST_ASSERT(create_temp_path(rx_pcap_path, sizeof(rx_pcap_path), "pcap_stats_rx") == 0,
		    "Failed to create RX temp path");
	TEST_ASSERT(create_temp_path(stats_tx_path, sizeof(stats_tx_path), "pcap_stats_tx") == 0,
		    "Failed to create TX temp path");
	TEST_ASSERT(create_test_pcap(rx_pcap_path, NUM_PACKETS) == 0,
		    "Failed to create input pcap");

	ret = snprintf(devargs, sizeof(devargs),
		       "rx_pcap=%s,tx_pcap=%s", rx_pcap_path, stats_tx_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_stats", devargs, &port_id) == 0,
		    "Failed to create stats vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup stats port");

	/* Verify stats start at zero */
	TEST_ASSERT(rte_eth_stats_reset(port_id) == 0,
		    "Failed to reset stats");
	TEST_ASSERT(rte_eth_stats_get(port_id, &stats) == 0,
		    "Failed to get stats");
	TEST_ASSERT(stats.ipackets == 0 && stats.opackets == 0 &&
		    stats.ibytes == 0 && stats.obytes == 0,
		    "Initial stats not zero");

	/* RX and verify stats */
	receive_packets(port_id, mbufs, NUM_PACKETS, &received);
	TEST_ASSERT(rte_eth_stats_get(port_id, &stats) == 0,
		    "Failed to get stats after RX");
	TEST_ASSERT_EQUAL(stats.ipackets, received,
			  "RX stats: ipackets=%"PRIu64", received=%u",
			  stats.ipackets, received);
	TEST_ASSERT(stats.ibytes > 0,
		    "RX stats: ibytes should be > 0");
	TEST_ASSERT_EQUAL(stats.ibytes, (uint64_t)received * sizeof(test_packet),
			  "RX stats: ibytes=%"PRIu64", expected=%"PRIu64,
			  stats.ibytes,
			  (uint64_t)received * sizeof(test_packet));

	/* TX and verify stats */
	nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, received);
	TEST_ASSERT(rte_eth_stats_get(port_id, &stats) == 0,
		    "Failed to get stats after TX");
	TEST_ASSERT_EQUAL(stats.opackets, (uint64_t)nb_tx,
			  "TX stats: opackets=%"PRIu64", sent=%u",
			  stats.opackets, nb_tx);
	TEST_ASSERT(stats.obytes > 0,
		    "TX stats: obytes should be > 0");
	TEST_ASSERT_EQUAL(stats.obytes, (uint64_t)nb_tx * sizeof(test_packet),
			  "TX stats: obytes=%"PRIu64", expected=%"PRIu64,
			  stats.obytes,
			  (uint64_t)nb_tx * sizeof(test_packet));

	for (unsigned int i = 0; i < RTE_DIM(names); i++)
		TEST_ASSERT_SUCCESS(rte_eth_xstats_get_id_by_name(port_id, names[i], &ids[i]),
				"Missing %s", names[i]);
	ret = rte_eth_xstats_get_by_id(port_id, ids, values, RTE_DIM(ids));
	TEST_ASSERT_EQUAL(ret, (int)RTE_DIM(ids), "Cannot retrieve queue statistics");
	TEST_ASSERT(values[0] == stats.ipackets && values[1] == stats.ibytes &&
			values[2] == stats.opackets && values[3] == stats.obytes,
			"Port and queue counters differ");

	/* Verify stats reset */
	TEST_ASSERT(rte_eth_stats_reset(port_id) == 0,
		    "Failed to reset stats");
	TEST_ASSERT(rte_eth_stats_get(port_id, &stats) == 0,
		    "Failed to get stats after reset");
	TEST_ASSERT(stats.ipackets == 0 && stats.opackets == 0,
		    "Stats not reset to zero");
	ret = rte_eth_xstats_get_by_id(port_id, ids, values, RTE_DIM(ids));
	TEST_ASSERT_EQUAL(ret, (int)RTE_DIM(ids), "Cannot retrieve reset statistics");
	for (unsigned int i = 0; i < RTE_DIM(names); i++)
		TEST_ASSERT_EQUAL(values[i], 0, "%s not reset", names[i]);

	cleanup_pcap_vdev("net_pcap_stats", port_id);
	remove_temp_file(rx_pcap_path);
	remove_temp_file(stats_tx_path);

	printf("Statistics PASSED: RX=%u, TX=%d\n", received, nb_tx);
	return TEST_SUCCESS;
}

/*
 * Test: Jumbo frame RX (multi-segment mbufs)
 */
static int
test_jumbo_rx(void)
{
	struct rte_mbuf *mbufs[NUM_PACKETS];
	char jumbo_pcap_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	unsigned int received, i;
	int ret;
	const unsigned int num_jumbo = 16;

	printf("Testing jumbo frame RX (%u byte packets, multi-segment)\n",
	       PKT_SIZE_JUMBO);

	TEST_ASSERT(create_temp_path(jumbo_pcap_path, sizeof(jumbo_pcap_path), "pcap_jumbo") == 0,
		    "Failed to create temp path");
	TEST_ASSERT(create_sized_pcap(jumbo_pcap_path, num_jumbo,
				      PKT_SIZE_JUMBO) == 0,
		    "Failed to create jumbo pcap");

	ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s", jumbo_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_jumbo", devargs, &port_id) == 0,
		    "Failed to create jumbo RX vdev");

	/* Jumbo frames require scatter to receive into multi-segment mbufs */
	struct rte_eth_conf jumbo_conf = {
		.rxmode.offloads = RTE_ETH_RX_OFFLOAD_SCATTER |
				   RTE_ETH_RX_OFFLOAD_TIMESTAMP,
	};
	TEST_ASSERT(setup_pcap_port_conf(port_id, &jumbo_conf) == 0,
		    "Failed to setup jumbo RX port");

	receive_packets(port_id, mbufs, num_jumbo, &received);
	TEST_ASSERT_EQUAL(received, num_jumbo,
			  "Received %u packets, expected %u", received, num_jumbo);

	/* Verify all packets are jumbo size (may be multi-segment) */
	for (i = 0; i < received; i++) {
		uint32_t pkt_len = rte_pktmbuf_pkt_len(mbufs[i]);
		uint16_t nb_segs = mbufs[i]->nb_segs;

		TEST_ASSERT_EQUAL(pkt_len, PKT_SIZE_JUMBO,
				  "Packet %u: size %u, expected %u",
				  i, pkt_len, PKT_SIZE_JUMBO);

		/* Jumbo frames should use multiple segments */
		if (nb_segs > 1)
			printf("  Packet %u: %u segments\n", i, nb_segs);
	}

	rte_pktmbuf_free_bulk(mbufs, received);
	cleanup_pcap_vdev("net_pcap_jumbo", port_id);
	remove_temp_file(jumbo_pcap_path);

	printf("Jumbo RX PASSED: %u jumbo packets received\n", received);
	return TEST_SUCCESS;
}

/*
 * Test: Jumbo frame TX (multi-segment mbufs)
 */
static int
test_jumbo_tx(void)
{
	struct rte_mbuf *mbufs[MAX_PKT_BURST];
	char tx_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	uint16_t sizes[MAX_PKT_BURST];
	int nb_tx, pkt_count;
	unsigned int i;
	int ret;
	const unsigned int num_jumbo = 8;

	printf("Testing jumbo frame TX (multi-segment mbufs)\n");

	TEST_ASSERT(create_temp_path(tx_path, sizeof(tx_path),
				     "pcap_jumbo_tx") == 0,
		    "Failed to create temp file path");

	ret = snprintf(devargs, sizeof(devargs), "tx_pcap=%s", tx_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_jumbo_tx", devargs, &port_id) == 0,
		    "Failed to create TX vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup TX port");

	/* Allocate multi-segment mbufs for jumbo frames */
	for (i = 0; i < num_jumbo; i++) {
		mbufs[i] = alloc_jumbo_mbuf(PKT_SIZE_JUMBO, (uint8_t)(i & 0xFF));
		if (mbufs[i] == NULL) {
			/* Free already allocated mbufs */
			while (i > 0)
				rte_pktmbuf_free(mbufs[--i]);
			cleanup_pcap_vdev("net_pcap_jumbo_tx", port_id);
			remove_temp_file(tx_path);
			return TEST_FAILED;
		}
		printf("  Packet %u: %u segments for %u bytes\n",
		       i, mbufs[i]->nb_segs, PKT_SIZE_JUMBO);
	}

	nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, num_jumbo);
	/* Free any unsent mbufs */
	for (i = nb_tx; i < num_jumbo; i++)
		rte_pktmbuf_free(mbufs[i]);

	TEST_ASSERT_EQUAL(nb_tx, (int)num_jumbo,
			  "TX burst failed: sent %d/%u", nb_tx, num_jumbo);

	cleanup_pcap_vdev("net_pcap_jumbo_tx", port_id);

	/* Verify pcap file has correct packet count and sizes */
	pkt_count = get_pcap_packet_sizes(tx_path, sizes, MAX_PKT_BURST);
	TEST_ASSERT_EQUAL(pkt_count, (int)num_jumbo,
			  "Pcap file has %d packets, expected %u",
			  pkt_count, num_jumbo);

	for (i = 0; i < (unsigned int)pkt_count; i++) {
		TEST_ASSERT_EQUAL(sizes[i], PKT_SIZE_JUMBO,
				  "Packet %u: size %u, expected %u",
				  i, sizes[i], PKT_SIZE_JUMBO);
	}

	remove_temp_file(tx_path);

	printf("Jumbo TX PASSED: %d jumbo packets written\n", nb_tx);
	return TEST_SUCCESS;
}

/*
 * Test: Layering on Linux network interface
 */
static int
test_iface(void)
{
	struct rte_mbuf *mbufs[MAX_PKT_BURST];
	struct rte_eth_dev_info dev_info;
	char devargs[256];
	uint16_t port_id;
	const char *iface;
	int ret, nb_tx, nb_pkt;

	printf("Testing pcap on network interface\n");

	iface = find_test_iface(false);
	if (iface == NULL) {
		printf("No suitable interface, skipping\n");
		return TEST_SKIPPED;
	}
	printf("Using interface: %s\n", iface);

	ret = snprintf(devargs, sizeof(devargs), "iface=%s", iface);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	if (rte_vdev_init("net_pcap_iface", devargs) < 0) {
		printf("Cannot create iface vdev (needs root?), skipping\n");
		return TEST_SKIPPED;
	}

	TEST_ASSERT(rte_eth_dev_get_port_by_name("net_pcap_iface",
						 &port_id) == 0,
		    "Failed to get iface port ID");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup iface port");

	ret = rte_eth_dev_info_get(port_id, &dev_info);
	TEST_ASSERT(ret == 0, "Failed to get dev info: %s", rte_strerror(-ret));

	printf("Driver: %s, max_rx_queues=%u, max_tx_queues=%u\n",
	       dev_info.driver_name, dev_info.max_rx_queues,
	       dev_info.max_tx_queues);

	/* Use packet_burst_generator for interface test */
	nb_pkt = generate_test_packets(mp, mbufs, MAX_PKT_BURST,
				       PACKET_BURST_GEN_PKT_LEN);
	TEST_ASSERT(nb_pkt > 0, "Failed to generate packets");

	nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, nb_pkt);
	if (nb_tx < nb_pkt)
		rte_pktmbuf_free_bulk(&mbufs[nb_tx], nb_pkt - nb_tx);

	cleanup_pcap_vdev("net_pcap_iface", port_id);

	printf("Interface test PASSED: sent %d packets\n", nb_tx);
	return TEST_SUCCESS;
}

/*
 * Test: Link status and speed reporting
 *
 * This test verifies that:
 * 1. In interface (pass-through) mode, link state reflects the real interface
 * 2. In file mode, link status follows device started/stopped state
 * 3. Link speed values are properly reported
 */
static int
test_link_status(void)
{
	struct rte_eth_link link;
	char rx_pcap_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	const char *iface;
	int ret;

	printf("Testing link status reporting\n");

	/*
	 * Test 1: Interface (pass-through) mode
	 * Link state should reflect the underlying interface
	 */
	iface = find_test_iface(false);
	if (iface != NULL) {
		printf("  Testing interface mode with: %s\n", iface);

		ret = snprintf(devargs, sizeof(devargs), "iface=%s", iface);
		TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
			    "devargs string truncated");
		if (rte_vdev_init("net_pcap_link_iface", devargs) == 0) {
			ret = rte_eth_dev_get_port_by_name("net_pcap_link_iface", &port_id);
			TEST_ASSERT(ret == 0, "Failed to get port ID");

			ret = setup_pcap_port(port_id);
			TEST_ASSERT(ret == 0, "Failed to setup port");

			/* Get link status */
			ret = rte_eth_link_get_nowait(port_id, &link);
			TEST_ASSERT(ret == 0, "Failed to get link: %s", rte_strerror(-ret));

			printf("    Link status: %s\n",
			       link.link_status ? "UP" : "DOWN");
			printf("    Link speed: %u Mbps\n", link.link_speed);
			printf("    Link duplex: %s\n",
			       link.link_duplex ? "full" : "half");
			printf("    Link autoneg: %s\n",
			       link.link_autoneg ? "enabled" : "disabled");

			/*
			 * For loopback interface, link should be up.
			 * Speed may be 0 or undefined for virtual interfaces.
			 */
			if (strcmp(iface, "lo") == 0) {
				TEST_ASSERT(link.link_status == RTE_ETH_LINK_UP,
					    "Loopback should report link UP");
			}

			/*
			 * Verify link_get returns consistent results
			 */
			struct rte_eth_link link2;
			ret = rte_eth_link_get(port_id, &link2);
			TEST_ASSERT(ret == 0, "Second link_get failed");
			TEST_ASSERT(link.link_status == link2.link_status,
				    "Link status inconsistent between calls");

			cleanup_pcap_vdev("net_pcap_link_iface", port_id);
			printf("  Interface mode link test PASSED\n");
		} else {
			printf("  Cannot create iface vdev (needs root?), skipping iface test\n");
		}
	} else {
		printf("  No suitable interface found, skipping iface test\n");
	}

	/*
	 * Test 2: File mode
	 * Link status should be DOWN before start, UP after start
	 */
	printf("  Testing file mode link status\n");

	/* Create a simple pcap file for testing */
	TEST_ASSERT(create_temp_path(rx_pcap_path, sizeof(rx_pcap_path), "pcap_link") == 0,
		    "Failed to create temp path");
	TEST_ASSERT(create_test_pcap(rx_pcap_path, 1) == 0,
		    "Failed to create test pcap");

	ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s", rx_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_link_file", devargs, &port_id) == 0,
		    "Failed to create file vdev");

	/* Before starting: configure but don't start */
	struct rte_eth_conf port_conf = { 0 };
	ret = rte_eth_dev_configure(port_id, 1, 1, &port_conf);
	TEST_ASSERT(ret == 0, "Failed to configure port");

	ret = rte_eth_rx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL, mp);
	TEST_ASSERT(ret == 0, "Failed to setup RX queue");

	ret = rte_eth_tx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL);
	TEST_ASSERT(ret == 0, "Failed to setup TX queue");

	/* Check link before start - should be DOWN */
	ret = rte_eth_link_get_nowait(port_id, &link);
	TEST_ASSERT(ret == 0, "Failed to get link before start");
	printf("    Before start: link %s, speed %u Mbps\n",
	       link.link_status ? "UP" : "DOWN", link.link_speed);
	TEST_ASSERT(link.link_status == RTE_ETH_LINK_DOWN,
		    "Link should be DOWN before start");

	/* Start the port */
	ret = rte_eth_dev_start(port_id);
	TEST_ASSERT(ret == 0, "Failed to start port");

	/* Check link after start - should be UP */
	ret = rte_eth_link_get_nowait(port_id, &link);
	TEST_ASSERT(ret == 0, "Failed to get link after start");
	printf("    After start: link %s, speed %u Mbps\n",
	       link.link_status ? "UP" : "DOWN", link.link_speed);
	TEST_ASSERT(link.link_status == RTE_ETH_LINK_UP,
		    "Link should be UP after start");

	/* Stop the port */
	ret = rte_eth_dev_stop(port_id);
	TEST_ASSERT(ret == 0, "Failed to stop port");

	/* Check link after stop - should be DOWN again */
	ret = rte_eth_link_get_nowait(port_id, &link);
	TEST_ASSERT(ret == 0, "Failed to get link after stop");
	printf("    After stop: link %s\n",
	       link.link_status ? "UP" : "DOWN");
	TEST_ASSERT(link.link_status == RTE_ETH_LINK_DOWN,
		    "Link should be DOWN after stop");

	rte_vdev_uninit("net_pcap_link_file");
	remove_temp_file(rx_pcap_path);

	printf("Link status test PASSED\n");
	return TEST_SUCCESS;
}

static int
count_link_change(uint16_t port_id __rte_unused, enum rte_eth_event_type event __rte_unused,
		void *cb_arg, void *ret_param __rte_unused)
{
	RTE_ATOMIC(int) *count = cb_arg;

	rte_atomic_fetch_add_explicit(count, 1, rte_memory_order_relaxed);
	return 0;
}

/* The alarm thread updates the counter after the link has changed. */
static int
wait_link_change(uint16_t port_id, int status, const RTE_ATOMIC(int) *count)
{
	struct rte_eth_link link;

	for (int i = 0; i < 30; i++) {
		int events = rte_atomic_load_explicit(count, rte_memory_order_relaxed);

		if (events != 0 && rte_eth_link_get_nowait(port_id, &link) == 0 &&
				link.link_status == status)
			return events;
		rte_delay_us_sleep(100 * 1000);
	}
	return 0;
}

#ifdef RTE_EXEC_ENV_WINDOWS
static int
test_lsc_iface(void)
{
	printf("  Link toggle test not supported on Windows, skipping\n");
	return TEST_SKIPPED;
}
#else
/*
 * Test: Link Status Change (LSC) interrupt support
 *
 * Verifies that:
 * 1. LSC capability is NOT advertised for file mode
 * 2. LSC capability IS advertised for iface mode
 * 3. LSC callback fires when the underlying interface goes down/up
 *
 * Requires a toggleable Ethernet interface created before running:
 *   Linux:   ip link add dummy0 type dummy && ip link set dummy0 up
 *   FreeBSD: ifconfig disc0 create && ifconfig disc0 up
 *
 * Skipped if no suitable interface is found or on Windows.
 */

/*
 * Helper: Set interface link up or down via ioctl.
 * Returns 0 on success, -errno on failure.
 */
static int
set_iface_up_down(const char *ifname, bool up)
{
	struct ifreq ifr;
	int fd, ret;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -errno;

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifname, IFNAMSIZ);

	ret = ioctl(fd, SIOCGIFFLAGS, &ifr);
	if (ret < 0) {
		ret = -errno;
		close(fd);
		return ret;
	}

	if (!up && (ifr.ifr_flags & IFF_UP) == 0) {
		close(fd);
		return -ENETDOWN;
	}
	if (up)
		ifr.ifr_flags |= IFF_UP;
	else
		ifr.ifr_flags &= ~IFF_UP;

	ret = ioctl(fd, SIOCSIFFLAGS, &ifr);
	if (ret < 0)
		ret = -errno;
	else
		ret = 0;

	close(fd);
	return ret;
}

static int
test_lsc_iface(void)
{
	static RTE_ATOMIC(int) callbacks;
	struct rte_eth_dev_info dev_info;
	char devargs[256];
	int ret, down, up;

	printf("Testing Link Status Change (LSC) support\n");

	/*
	 * Test 1: Verify LSC is NOT advertised for file mode
	 */
	printf("  Testing file mode does not advertise LSC\n");
	{
		char lsc_pcap_path[PATH_MAX];
		uint16_t file_port_id;

		TEST_ASSERT(create_temp_path(lsc_pcap_path, sizeof(lsc_pcap_path),
					     "pcap_lsc") == 0,
			    "Failed to create temp path");
		TEST_ASSERT(create_test_pcap(lsc_pcap_path, 1) == 0,
			    "Failed to create test pcap");

		ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s", lsc_pcap_path);
		TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
			    "devargs string truncated");
		TEST_ASSERT(create_pcap_vdev("net_pcap_lsc_file", devargs,
					     &file_port_id) == 0,
			    "Failed to create file vdev");

		ret = rte_eth_dev_info_get(file_port_id, &dev_info);
		TEST_ASSERT(ret == 0, "Failed to get dev info");

		TEST_ASSERT((*dev_info.dev_flags & RTE_ETH_DEV_INTR_LSC) == 0,
			    "File mode should NOT advertise LSC capability");

		rte_vdev_uninit("net_pcap_lsc_file");
		remove_temp_file(lsc_pcap_path);
		printf("  File mode LSC check PASSED\n");
	}

	struct rte_eth_link link;
	struct rte_eth_conf port_conf = {
		.intr_conf.lsc = 1,
	};
	uint16_t port_id;

	/*
	 * Test 2: Use a toggleable interface to test link change events.
	 * Skip if not present.
	 */
	const char *lsc_iface = find_test_iface(true);
	if (lsc_iface == NULL) {
		printf("  No toggleable interface found, skipping link change test\n");
		printf("  Linux:   ip link add dummy0 type dummy && ip link set dummy0 up\n");
		printf("  FreeBSD: ifconfig disc0 create && ifconfig disc0 up\n");
		return TEST_SKIPPED;
	}

	printf("  Testing iface mode LSC with: %s\n", lsc_iface);

	ret = snprintf(devargs, sizeof(devargs), "iface=%s", lsc_iface);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	ret = rte_vdev_init("net_pcap_lsc", devargs);
	if (ret < 0) {
		printf("  Cannot create iface vdev for %s, skipping\n", lsc_iface);
		return TEST_SKIPPED;
	}

	ret = rte_eth_dev_get_port_by_name("net_pcap_lsc", &port_id);
	if (ret != 0) {
		rte_vdev_uninit("net_pcap_lsc");
		return TEST_FAILED;
	}

	/* Verify LSC capability is advertised */
	ret = rte_eth_dev_info_get(port_id, &dev_info);
	if (ret != 0 || (*dev_info.dev_flags & RTE_ETH_DEV_INTR_LSC) == 0) {
		rte_vdev_uninit("net_pcap_lsc");
		printf("  Cannot verify LSC capability on %s (ret=%d)\n", lsc_iface, ret);
		return TEST_FAILED;
	}
	printf("    LSC capability advertised: yes\n");

	/* Configure with LSC enabled and start */
	if (setup_pcap_port_conf(port_id, &port_conf) != 0 ||
			rte_eth_link_get_nowait(port_id, &link) != 0) {
		cleanup_pcap_vdev("net_pcap_lsc", port_id);
		return TEST_FAILED;
	}
	if (link.link_status != RTE_ETH_LINK_UP) {
		printf("  %s is down, skipping link change test\n", lsc_iface);
		cleanup_pcap_vdev("net_pcap_lsc", port_id);
		return TEST_SKIPPED;
	}

	rte_atomic_store_explicit(&callbacks, 0, rte_memory_order_relaxed);
	ret = rte_eth_dev_callback_register(port_id, RTE_ETH_EVENT_INTR_LSC,
			count_link_change, &callbacks);
	if (ret != 0) {
		cleanup_pcap_vdev("net_pcap_lsc", port_id);
		return TEST_FAILED;
	}

	ret = set_iface_up_down(lsc_iface, false);
	if (ret != 0) {
		printf("  Cannot bring %s down (%s), skipping\n", lsc_iface, strerror(-ret));
		rte_eth_dev_callback_unregister(port_id, RTE_ETH_EVENT_INTR_LSC,
				count_link_change, &callbacks);
		cleanup_pcap_vdev("net_pcap_lsc", port_id);
		return TEST_SKIPPED;
	}
	/* Restore the interface even if the down event times out. */
	down = wait_link_change(port_id, RTE_ETH_LINK_DOWN, &callbacks);
	rte_atomic_store_explicit(&callbacks, 0, rte_memory_order_relaxed);
	ret = set_iface_up_down(lsc_iface, true);
	up = ret == 0 && down != 0 ? wait_link_change(port_id, RTE_ETH_LINK_UP, &callbacks) : 0;
	rte_eth_dev_stop(port_id);
	rte_eth_dev_callback_unregister(port_id, RTE_ETH_EVENT_INTR_LSC,
			count_link_change, &callbacks);
	rte_vdev_uninit("net_pcap_lsc");

	TEST_ASSERT_SUCCESS(ret, "Failed to restore %s: %s", lsc_iface, strerror(-ret));
	TEST_ASSERT(down > 0, "No link down notification for %s", lsc_iface);
	TEST_ASSERT(up > 0, "No link up notification for %s", lsc_iface);
	printf("    Interface down: link DOWN, callbacks=%d\n", down);
	printf("    Interface up: link UP, callbacks=%d\n", up);
	printf("LSC test PASSED\n");
	return TEST_SUCCESS;
}
#endif /* RTE_EXEC_ENV_WINDOWS */

/*
 * Test: EOF notification via link status change
 *
 * Verifies that:
 * 1. The eof devarg causes link down + LSC event at end of pcap file
 * 2. link_get reports DOWN after EOF
 * 3. Stop/start resets the EOF state and replays the file
 * 4. The eof and infinite_rx options are mutually exclusive
 */

static int
test_eof_rx(void)
{
	static RTE_ATOMIC(int) callbacks;
	struct rte_mbuf *mbufs[MAX_PKT_BURST];
	struct rte_eth_conf port_conf = {
		.intr_conf.lsc = 1,
	};
	struct rte_eth_link link;
	char eof_pcap_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	unsigned int total_rx;
	int ret;

	printf("Testing EOF notification via link status change\n");

	/* Create pcap file with known number of packets */
	TEST_ASSERT(create_temp_path(eof_pcap_path, sizeof(eof_pcap_path),
				     "pcap_eof") == 0,
		    "Failed to create temp file path");
	TEST_ASSERT(create_test_pcap(eof_pcap_path, NUM_PACKETS) == 0,
		    "Failed to create test pcap file");

	/*
	 * Test 1: EOF triggers link down and LSC callback
	 */
	printf("  Testing EOF triggers link down and LSC event\n");

	ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s,eof=1",
		       eof_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	ret = rte_vdev_init("net_pcap_eof", devargs);
	TEST_ASSERT(ret == 0, "Failed to create eof vdev: %s",
		    rte_strerror(-ret));

	ret = rte_eth_dev_get_port_by_name("net_pcap_eof", &port_id);
	TEST_ASSERT(ret == 0, "Failed to get port ID");

	/* Verify LSC capability is advertised */
	struct rte_eth_dev_info dev_info;
	ret = rte_eth_dev_info_get(port_id, &dev_info);
	TEST_ASSERT(ret == 0, "Failed to get dev info");
	TEST_ASSERT(*dev_info.dev_flags & RTE_ETH_DEV_INTR_LSC,
		    "EOF mode should advertise LSC capability");

	/* Register LSC callback */
	rte_atomic_store_explicit(&callbacks, 0, rte_memory_order_relaxed);
	ret = rte_eth_dev_callback_register(port_id, RTE_ETH_EVENT_INTR_LSC,
			count_link_change, &callbacks);
	TEST_ASSERT(ret == 0, "Failed to register LSC callback");

	/* Configure with LSC enabled and start */
	TEST_ASSERT(setup_pcap_port_conf(port_id, &port_conf) == 0,
		    "Failed to setup port with LSC");

	/* Verify link is up initially */
	ret = rte_eth_link_get_nowait(port_id, &link);
	TEST_ASSERT(ret == 0, "Failed to get link");
	TEST_ASSERT(link.link_status == RTE_ETH_LINK_UP,
		    "Link should be UP after start");

	/* Drain all packets from the pcap file */
	total_rx = 0;
	for (int attempts = 0; attempts < 200; attempts++) {
		uint16_t nb_rx = rte_eth_rx_burst(port_id, 0, mbufs,
						  MAX_PKT_BURST);
		if (nb_rx > 0) {
			rte_pktmbuf_free_bulk(mbufs, nb_rx);
			total_rx += nb_rx;
		} else if (total_rx >= NUM_PACKETS) {
			/* Got all packets and rx returned 0 — EOF hit */
			break;
		}
	}

	printf("    Received %u packets (expected %d)\n", total_rx, NUM_PACKETS);
	TEST_ASSERT_EQUAL(total_rx, NUM_PACKETS,
			  "Should receive exactly %d packets", NUM_PACKETS);

	/* Verify link went down */
	ret = rte_eth_link_get_nowait(port_id, &link);
	TEST_ASSERT(ret == 0, "Failed to get link after EOF");
	TEST_ASSERT(link.link_status == RTE_ETH_LINK_DOWN,
		    "Link should be DOWN after EOF");

	ret = wait_link_change(port_id, RTE_ETH_LINK_DOWN, &callbacks);
	TEST_ASSERT_EQUAL(ret, 1, "Expected one EOF callback, got %d", ret);
	printf("    EOF signaled: link DOWN, callback fired\n");

	/*
	 * Test 2: Stop/start resets EOF and replays the file
	 */
	printf("  Testing restart replays pcap file\n");

	ret = rte_eth_dev_stop(port_id);
	TEST_ASSERT(ret == 0, "Failed to stop port");

	rte_atomic_store_explicit(&callbacks, 0, rte_memory_order_relaxed);

	ret = rte_eth_dev_start(port_id);
	TEST_ASSERT(ret == 0, "Failed to restart port");

	/* Verify link is up again */
	ret = rte_eth_link_get_nowait(port_id, &link);
	TEST_ASSERT(ret == 0, "Failed to get link after restart");
	TEST_ASSERT(link.link_status == RTE_ETH_LINK_UP,
		    "Link should be UP after restart");

	/* Read packets again */
	total_rx = 0;
	for (int attempts = 0; attempts < 200; attempts++) {
		uint16_t nb_rx = rte_eth_rx_burst(port_id, 0, mbufs,
						  MAX_PKT_BURST);
		if (nb_rx > 0) {
			rte_pktmbuf_free_bulk(mbufs, nb_rx);
			total_rx += nb_rx;
		} else if (total_rx >= NUM_PACKETS) {
			break;
		}
	}

	TEST_ASSERT_EQUAL(total_rx, NUM_PACKETS,
			  "Restart: should receive %d packets, got %u",
			  NUM_PACKETS, total_rx);

	ret = wait_link_change(port_id, RTE_ETH_LINK_DOWN, &callbacks);
	TEST_ASSERT_EQUAL(ret, 1, "Expected one EOF callback on restart, got %d", ret);
	printf("    Restart replay: %u packets, EOF signaled again\n", total_rx);

	/* Cleanup */
	rte_eth_dev_stop(port_id);
	rte_eth_dev_callback_unregister(port_id, RTE_ETH_EVENT_INTR_LSC,
			count_link_change, &callbacks);
	rte_vdev_uninit("net_pcap_eof");

	/*
	 * Test 3: eof + infinite_rx is rejected
	 */
	printf("  Testing eof + infinite_rx mutual exclusion\n");

	ret = snprintf(devargs, sizeof(devargs),
		       "rx_pcap=%s,eof=1,infinite_rx=1", eof_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	ret = rte_vdev_init("net_pcap_eof_bad", devargs);
	TEST_ASSERT(ret != 0, "eof + infinite_rx should be rejected");
	printf("    Mutual exclusion check PASSED\n");

	remove_temp_file(eof_pcap_path);

	printf("EOF test PASSED\n");
	return TEST_SUCCESS;
}

/*
 * Test: Verify receive timestamps from pcap file
 */
static int
test_rx_timestamp(void)
{
	struct rte_mbuf *mbufs[NUM_PACKETS];
	char timestamp_pcap_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	unsigned int received, i;
	int ret;
	const uint32_t base_sec = 1000;
	const uint32_t usec_increment = 10000; /* 10ms between packets */
	rte_mbuf_timestamp_t prev_ts = 0;

	printf("Testing RX timestamp accuracy\n");

	TEST_ASSERT(create_temp_path(timestamp_pcap_path, sizeof(timestamp_pcap_path),
				     "pcap_ts") == 0,
		    "Failed to create temp path");
	TEST_ASSERT(create_timestamped_pcap(timestamp_pcap_path, NUM_PACKETS,
					    base_sec, usec_increment) == 0,
		    "Failed to create timestamped pcap");

	ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s", timestamp_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_ts", devargs, &port_id) == 0,
		    "Failed to create timestamp vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup timestamp port");

	/* Try to initialize timestamp dynamic field access */
	TEST_ASSERT(timestamp_init() == 0, "Timestamp dynfield not available");

	receive_packets(port_id, mbufs, NUM_PACKETS, &received);
	TEST_ASSERT_EQUAL(received, NUM_PACKETS,
			  "Received %u packets, expected %d", received, NUM_PACKETS);

	/* Check if first packet has timestamp flag set */
	if (!mbuf_has_timestamp(mbufs[0])) {
		printf("Timestamps not enabled in mbufs, skipping validation\n");
		rte_pktmbuf_free_bulk(mbufs, received);
		cleanup_pcap_vdev("net_pcap_ts", port_id);
		return TEST_SKIPPED;
	}

	for (i = 0; i < received; i++) {
		struct rte_mbuf *m = mbufs[i];

		TEST_ASSERT(mbuf_has_timestamp(m),
			    "Packet %u missing timestamp flag", i);

		/* PCAP PMD stores timestamp in nanoseconds */
		rte_mbuf_timestamp_t ts = mbuf_timestamp_get(mbufs[i]);
		uint64_t expected = (uint64_t)base_sec * NS_PER_S
			+ (uint64_t)i * usec_increment * 1000;

		TEST_ASSERT_EQUAL(ts, expected,
				  "Packet %u: timestamp mismatch, expected=%"PRIu64
				  " actual=%"PRIu64, i, expected, ts);

		/* Verify monotonically increasing timestamps */
		if (i > 0) {
			TEST_ASSERT(ts >= prev_ts,
				    "Packet %u: timestamp not monotonic %"PRIu64" > %"PRIu64,
				    i, prev_ts, ts);
		}
		prev_ts = ts;
	}

	rte_pktmbuf_free_bulk(mbufs, received);
	cleanup_pcap_vdev("net_pcap_ts", port_id);
	remove_temp_file(timestamp_pcap_path);

	printf("RX timestamp PASSED: %u packets with valid timestamps\n", received);
	return TEST_SUCCESS;
}

/* Helper: Generate packets for multi-queue tests */
static int
generate_mq_test_packets(struct rte_mbuf **pkts, unsigned int nb_pkts, uint16_t queue_id)
{
	struct rte_ether_hdr eth_hdr;
	struct rte_ipv4_hdr ip_hdr;
	struct rte_udp_hdr udp_hdr;
	uint16_t pkt_data_len;
	unsigned int i;

	initialize_eth_header(&eth_hdr, &src_mac, &dst_mac, RTE_ETHER_TYPE_IPV4, 0, 0);
	pkt_data_len = sizeof(struct rte_udp_hdr);
	initialize_udp_header(&udp_hdr, 1234, 1234, pkt_data_len);
	initialize_ipv4_header(&ip_hdr, IPV4_ADDR(192, 168, 1, 1), IPV4_ADDR(192, 168, 1, 2),
			       pkt_data_len + sizeof(struct rte_udp_hdr));

	for (i = 0; i < nb_pkts; i++) {
		pkts[i] = rte_pktmbuf_alloc(mp);
		if (pkts[i] == NULL) {
			printf("Failed to allocate mbuf\n");
			while (i > 0)
				rte_pktmbuf_free(pkts[--i]);
			return -1;
		}

		char *pkt_data = rte_pktmbuf_append(pkts[i], PACKET_BURST_GEN_PKT_LEN);
		if (pkt_data == NULL) {
			printf("Failed to append data to mbuf\n");
			rte_pktmbuf_free(pkts[i]);
			while (i > 0)
				rte_pktmbuf_free(pkts[--i]);
			return -1;
		}

		size_t offset = 0;
		memcpy(pkt_data + offset, &eth_hdr, sizeof(eth_hdr));
		offset += sizeof(eth_hdr);

		/* Mark packet with queue ID in IP packet_id field for tracing */
		ip_hdr.packet_id = rte_cpu_to_be_16((queue_id << 8) | (i & 0xFF));
		ip_hdr.hdr_checksum = 0;
		ip_hdr.hdr_checksum = rte_ipv4_cksum(&ip_hdr);

		memcpy(pkt_data + offset, &ip_hdr, sizeof(ip_hdr));
		offset += sizeof(ip_hdr);
		memcpy(pkt_data + offset, &udp_hdr, sizeof(udp_hdr));
	}
	return (int)nb_pkts;
}

/* Helper: Validate pcap file structure using libpcap */
static int
validate_pcap_file(const char *filename)
{
	pcap_t *pcap;
	char errbuf[PCAP_ERRBUF_SIZE];

	pcap = pcap_open_offline(filename, errbuf);
	if (pcap == NULL) {
		printf("Failed to validate pcap file %s: %s\n", filename, errbuf);
		return -1;
	}
	if (pcap_datalink(pcap) != DLT_EN10MB) {
		printf("Unexpected datalink type: %d\n", pcap_datalink(pcap));
		pcap_close(pcap);
		return -1;
	}
	pcap_close(pcap);
	return 0;
}

/*
 * Test: Multiple TX queues writing to separate pcap files
 *
 * This test creates a pcap PMD with multiple TX queues, each configured
 * to write to its own output file. We verify that:
 * 1. All packets from all queues are written
 * 2. Each resulting pcap file is valid
 * 3. Each file has the expected packet count
 */
static int
test_multi_tx_queue(void)
{
	char multi_tx_pcap_paths[MULTI_QUEUE_NUM_QUEUES][PATH_MAX];
	char devargs[512];
	uint16_t port_id;
	struct rte_eth_conf port_conf;
	struct rte_eth_txconf tx_conf;
	struct rte_mbuf *pkts[MULTI_QUEUE_BURST_SIZE];
	uint16_t q;
	int ret;
	unsigned int total_tx = 0;
	unsigned int tx_per_queue[MULTI_QUEUE_NUM_QUEUES] = {0};

	printf("Testing multiple TX queues to separate files\n");

	/* Create temp paths for each TX queue */
	for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++) {
		char prefix[32];
		snprintf(prefix, sizeof(prefix), "pcap_multi_tx%u", q);
		TEST_ASSERT(create_temp_path(multi_tx_pcap_paths[q],
					     sizeof(multi_tx_pcap_paths[q]), prefix) == 0,
			    "Failed to create temp path for queue %u", q);
	}

	/* Create the pcap PMD with multiple TX queues to separate files */
	ret = snprintf(devargs, sizeof(devargs), "tx_pcap=%s,tx_pcap=%s,tx_pcap=%s,tx_pcap=%s",
		 multi_tx_pcap_paths[0], multi_tx_pcap_paths[1],
		 multi_tx_pcap_paths[2], multi_tx_pcap_paths[3]);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");

	ret = rte_vdev_init("net_pcap_multi_tx", devargs);
	TEST_ASSERT_SUCCESS(ret, "Failed to create pcap PMD: %s", rte_strerror(-ret));

	ret = rte_eth_dev_get_port_by_name("net_pcap_multi_tx", &port_id);
	TEST_ASSERT_SUCCESS(ret, "Cannot find added pcap device");

	/* Activating only the first stream must not shrink the device. */
	TEST_ASSERT_SUCCESS(setup_pcap_port(port_id), "Failed to start one Tx queue");
	TEST_ASSERT_SUCCESS(rte_eth_dev_stop(port_id), "Failed to stop device");

	memset(&port_conf, 0, sizeof(port_conf));
	ret = rte_eth_dev_configure(port_id, 0, MULTI_QUEUE_NUM_QUEUES, &port_conf);
	TEST_ASSERT_SUCCESS(ret, "Failed to configure device: %s", rte_strerror(-ret));

	memset(&tx_conf, 0, sizeof(tx_conf));
	for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++) {
		tx_conf.tx_deferred_start = q % 2;
		ret = rte_eth_tx_queue_setup(port_id, q, RING_SIZE,
					     rte_eth_dev_socket_id(port_id), &tx_conf);
		TEST_ASSERT_SUCCESS(ret, "Failed to setup TX queue %u: %s", q, rte_strerror(-ret));
	}

	ret = rte_eth_dev_start(port_id);
	TEST_ASSERT_SUCCESS(ret, "Failed to start device: %s", rte_strerror(-ret));

	/* Only the even queues should have started with the device. */
	for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++) {
		struct rte_eth_txq_info info;
		uint8_t state = q % 2 == 0 ? RTE_ETH_QUEUE_STATE_STARTED :
				RTE_ETH_QUEUE_STATE_STOPPED;

		TEST_ASSERT_SUCCESS(rte_eth_tx_queue_info_get(port_id, q, &info),
				"Cannot read Tx queue %u", q);
		TEST_ASSERT_EQUAL(info.nb_desc, RING_SIZE, "Tx queue %u descriptor count", q);
		TEST_ASSERT_EQUAL(info.conf.tx_deferred_start, q % 2, "Tx queue %u config", q);
		TEST_ASSERT_EQUAL(info.queue_state, state, "Tx queue %u initial state", q);
		if (state == RTE_ETH_QUEUE_STATE_STOPPED) {
			TEST_ASSERT_SUCCESS(rte_eth_dev_tx_queue_start(port_id, q),
					"Cannot start Tx queue %u", q);
			TEST_ASSERT_SUCCESS(rte_eth_tx_queue_info_get(port_id, q, &info),
					"Cannot read Tx queue %u after start", q);
			TEST_ASSERT_EQUAL(info.queue_state, RTE_ETH_QUEUE_STATE_STARTED,
					"Tx queue %u did not start", q);
		}
	}

	/* Transmit packets from each queue */
	for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++) {
		unsigned int pkts_to_send = MULTI_QUEUE_NUM_PACKETS / MULTI_QUEUE_NUM_QUEUES;

		while (tx_per_queue[q] < pkts_to_send) {
			unsigned int burst = RTE_MIN(MULTI_QUEUE_BURST_SIZE,
						     pkts_to_send - tx_per_queue[q]);

			ret = generate_mq_test_packets(pkts, burst, q);
			TEST_ASSERT(ret >= 0, "Failed to generate packets for queue %u", q);

			uint16_t nb_tx = rte_eth_tx_burst(port_id, q, pkts, burst);
			for (unsigned int i = nb_tx; i < burst; i++)
				rte_pktmbuf_free(pkts[i]);

			tx_per_queue[q] += nb_tx;
			total_tx += nb_tx;

			if (nb_tx == 0) {
				printf("TX stall on queue %u\n", q);
				break;
			}
		}
		printf("  Queue %u: transmitted %u packets\n", q, tx_per_queue[q]);
	}

	rte_eth_dev_stop(port_id);
	rte_vdev_uninit("net_pcap_multi_tx");
	rte_delay_ms(100);

	/* Validate each pcap file */
	unsigned int total_in_files = 0;
	for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++) {
		ret = validate_pcap_file(multi_tx_pcap_paths[q]);
		TEST_ASSERT_SUCCESS(ret, "pcap file for queue %u is invalid", q);

		int pkt_count = count_pcap_packets(multi_tx_pcap_paths[q]);
		TEST_ASSERT(pkt_count >= 0, "Could not count packets in pcap file for queue %u", q);

		printf("  Queue %u file: %d packets\n", q, pkt_count);
		TEST_ASSERT_EQUAL((unsigned int)pkt_count, tx_per_queue[q],
				  "Queue %u: file has %d packets, expected %u",
				  q, pkt_count, tx_per_queue[q]);
		total_in_files += pkt_count;
	}

	printf("  Total packets transmitted: %u\n", total_tx);
	printf("  Total packets in all files: %u\n", total_in_files);

	TEST_ASSERT_EQUAL(total_in_files, total_tx,
			  "Total packet count mismatch: expected %u, got %u",
			  total_tx, total_in_files);

	for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++)
		remove_temp_file(multi_tx_pcap_paths[q]);

	printf("Multi-TX queue PASSED\n");
	return TEST_SUCCESS;
}

/*
 * Test: Multiple RX queues reading from the same pcap file
 *
 * This test creates a pcap PMD with multiple RX queues all configured
 * to read from the same input file. We verify that:
 * 1. Each queue can read packets
 * 2. Each queue reads the whole file
 * 3. EOF follows the last configured queue, including deferred queues
 */
static int
test_multi_rx_queue_same_file(void)
{
	char multi_rx_pcap_path[PATH_MAX];
	char devargs[512];
	uint16_t port_id;
	struct rte_eth_conf port_conf;
	struct rte_eth_link single, partial, final;
	struct rte_eth_rxconf rx_conf;
	struct rte_mbuf *pkts[MULTI_QUEUE_NUM_PACKETS + 1];
	uint16_t q;
	int ret, single_ret, partial_ret;
	unsigned int total_rx = 0;
	unsigned int rx_per_queue[MULTI_QUEUE_NUM_QUEUES] = {0};
	unsigned int seed_packets = MULTI_QUEUE_NUM_PACKETS;
	unsigned int expected_total;

	printf("Testing multiple RX queues from same file\n");

	TEST_ASSERT(create_temp_path(multi_rx_pcap_path, sizeof(multi_rx_pcap_path),
				     "pcap_multi_rx") == 0,
		    "Failed to create temp path");

	ret = create_test_pcap(multi_rx_pcap_path, seed_packets);
	TEST_ASSERT_SUCCESS(ret, "Failed to create seed pcap file");
	printf("  Created seed pcap file with %u packets\n", seed_packets);

	ret = snprintf(devargs, sizeof(devargs),
		 "rx_pcap=%s,rx_pcap=%s,rx_pcap=%s,rx_pcap=%s,eof=1",
		 multi_rx_pcap_path, multi_rx_pcap_path, multi_rx_pcap_path, multi_rx_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");

	ret = rte_vdev_init("net_pcap_multi_rx", devargs);
	TEST_ASSERT_SUCCESS(ret, "Failed to create pcap PMD: %s", rte_strerror(-ret));

	ret = rte_eth_dev_get_port_by_name("net_pcap_multi_rx", &port_id);
	TEST_ASSERT_SUCCESS(ret, "Cannot find added pcap device");

	TEST_ASSERT_SUCCESS(setup_pcap_port(port_id), "Failed to start one Rx queue");
	/* Extra streams from probe are not part of this configuration. */
	receive_packets(port_id, pkts, RTE_DIM(pkts), &total_rx);
	rte_pktmbuf_free_bulk(pkts, total_rx);
	single_ret = rte_eth_link_get_nowait(port_id, &single);
	TEST_ASSERT_SUCCESS(rte_eth_dev_stop(port_id), "Failed to stop device");

	memset(&port_conf, 0, sizeof(port_conf));
	ret = rte_eth_dev_configure(port_id, MULTI_QUEUE_NUM_QUEUES, 0, &port_conf);
	TEST_ASSERT_SUCCESS(ret, "Failed to configure device: %s", rte_strerror(-ret));

	memset(&rx_conf, 0, sizeof(rx_conf));
	for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++) {
		rx_conf.rx_deferred_start = q % 2;
		ret = rte_eth_rx_queue_setup(port_id, q, RING_SIZE,
					     rte_eth_dev_socket_id(port_id), &rx_conf, mp);
		TEST_ASSERT_SUCCESS(ret, "Failed to setup RX queue %u: %s", q, rte_strerror(-ret));
	}

	ret = rte_eth_dev_start(port_id);
	TEST_ASSERT_SUCCESS(ret, "Failed to start device: %s", rte_strerror(-ret));

	/* Only the even queues should have started with the device. */
	for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++) {
		struct rte_eth_rxq_info info;
		uint8_t state = q % 2 == 0 ? RTE_ETH_QUEUE_STATE_STARTED :
				RTE_ETH_QUEUE_STATE_STOPPED;

		TEST_ASSERT_SUCCESS(rte_eth_rx_queue_info_get(port_id, q, &info),
				"Cannot read Rx queue %u", q);
		TEST_ASSERT_EQUAL(info.nb_desc, RING_SIZE, "Rx queue %u descriptor count", q);
		TEST_ASSERT_EQUAL(info.mp, mp, "Rx queue %u mempool", q);
		TEST_ASSERT_EQUAL(info.rx_buf_size,
				rte_pktmbuf_data_room_size(mp) - RTE_PKTMBUF_HEADROOM,
				"Rx queue %u buffer size", q);
		TEST_ASSERT_EQUAL(info.conf.rx_deferred_start, q % 2, "Rx queue %u config", q);
		TEST_ASSERT_EQUAL(info.queue_state, state, "Rx queue %u initial state", q);
		if (state == RTE_ETH_QUEUE_STATE_STOPPED) {
			TEST_ASSERT_SUCCESS(rte_eth_dev_rx_queue_start(port_id, q),
					"Cannot start Rx queue %u", q);
			TEST_ASSERT_SUCCESS(rte_eth_rx_queue_info_get(port_id, q, &info),
					"Cannot read Rx queue %u after start", q);
			TEST_ASSERT_EQUAL(info.queue_state, RTE_ETH_QUEUE_STATE_STARTED,
					"Rx queue %u did not start", q);
		}
	}

	/* Drain one queue first. Repeated EOF on this queue must not end the port. */
	for (unsigned int i = 0; i < MULTI_QUEUE_NUM_QUEUES; i++) {
		unsigned int n;

		receive_packets(port_id, pkts, RTE_DIM(pkts), &n);
		rx_per_queue[0] += n;
		rte_pktmbuf_free_bulk(pkts, n);
	}
	total_rx = rx_per_queue[0];
	partial_ret = rte_eth_link_get_nowait(port_id, &partial);

	/* Receive packets from all queues. Each queue has its own file handle. */
	int empty_rounds = 0;
	while (empty_rounds < 10) {
		int received_this_round = 0;
		for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++) {
			uint16_t nb_rx = rte_eth_rx_burst(port_id, q, pkts, MULTI_QUEUE_BURST_SIZE);
			if (nb_rx > 0) {
				rx_per_queue[q] += nb_rx;
				total_rx += nb_rx;
				received_this_round += nb_rx;
				rte_pktmbuf_free_bulk(pkts, nb_rx);
			}
		}
		if (received_this_round == 0)
			empty_rounds++;
		else
			empty_rounds = 0;
	}

	printf("  RX Results:\n");
	for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++)
		printf("    Queue %u: received %u packets\n", q, rx_per_queue[q]);
	printf("    Total received: %u packets\n", total_rx);

	/* Each RX queue opens its own file handle, so each reads all packets */
	expected_total = seed_packets * MULTI_QUEUE_NUM_QUEUES;
	printf("    Expected total (each queue reads all): %u packets\n", expected_total);

	ret = rte_eth_link_get_nowait(port_id, &final);
	rte_eth_dev_stop(port_id);
	rte_vdev_uninit("net_pcap_multi_rx");
	remove_temp_file(multi_rx_pcap_path);

	TEST_ASSERT_SUCCESS(single_ret, "Cannot read link with one queue");
	TEST_ASSERT_EQUAL(single.link_status, RTE_ETH_LINK_DOWN, "Unused streams delayed EOF");
	TEST_ASSERT_SUCCESS(partial_ret, "Cannot read link after first EOF");
	TEST_ASSERT_EQUAL(partial.link_status, RTE_ETH_LINK_UP, "Link down with unread queues");
	TEST_ASSERT_SUCCESS(ret, "Cannot read link after final EOF");
	TEST_ASSERT_EQUAL(final.link_status, RTE_ETH_LINK_DOWN, "Link still up at final EOF");
	TEST_ASSERT(total_rx > 0, "No packets received at all");
	for (q = 0; q < MULTI_QUEUE_NUM_QUEUES; q++) {
		TEST_ASSERT(rx_per_queue[q] > 0, "Queue %u received no packets", q);
		TEST_ASSERT_EQUAL(rx_per_queue[q], seed_packets,
				  "Queue %u received %u packets, expected %u",
				  q, rx_per_queue[q], seed_packets);
	}
	TEST_ASSERT_EQUAL(total_rx, expected_total,
			  "Total RX mismatch: expected %u, got %u", expected_total, total_rx);

	printf("Multi-RX queue PASSED\n");
	return TEST_SUCCESS;
}

/*
 * Test: Device info reports correct queue counts and MTU limits
 *
 * This test verifies that rte_eth_dev_info_get() returns correct values:
 * 1. max_rx_queues matches the number of rx_pcap files passed
 * 2. max_tx_queues matches the number of tx_pcap files passed
 * 3. max_rx_pktlen and max_mtu are based on default snapshot length
 */
static int
test_dev_info(void)
{
	struct rte_eth_dev_info dev_info;
	char devargs[512];
	char rx_paths[3][PATH_MAX];
	char tx_paths[2][PATH_MAX];
	uint16_t port_id;
	int ret;
	unsigned int i;
	/* Default snapshot length is 65535 */
	const uint32_t default_snaplen = 65535;
	const uint32_t expected_max_rx = default_snaplen + RTE_ETHER_CRC_LEN;
	const uint32_t expected_max_mtu = default_snaplen - RTE_ETHER_HDR_LEN;

	printf("Testing device info reporting\n");

	/* Create temp RX pcap files (3 queues) */
	for (i = 0; i < 3; i++) {
		char prefix[32];
		snprintf(prefix, sizeof(prefix), "pcap_devinfo_rx%u", i);
		TEST_ASSERT(create_temp_path(rx_paths[i], sizeof(rx_paths[i]), prefix) == 0,
			    "Failed to create RX temp path %u", i);
		TEST_ASSERT(create_test_pcap(rx_paths[i], 1) == 0,
			    "Failed to create RX pcap %u", i);
	}

	/* Create temp TX pcap files (2 queues) */
	for (i = 0; i < 2; i++) {
		char prefix[32];
		snprintf(prefix, sizeof(prefix), "pcap_devinfo_tx%u", i);
		TEST_ASSERT(create_temp_path(tx_paths[i], sizeof(tx_paths[i]), prefix) == 0,
			    "Failed to create TX temp path %u", i);
	}

	/* Create device with 3 RX queues and 2 TX queues */
	ret = snprintf(devargs, sizeof(devargs),
		       "rx_pcap=%s,rx_pcap=%s,rx_pcap=%s,tx_pcap=%s,tx_pcap=%s",
		       rx_paths[0], rx_paths[1], rx_paths[2], tx_paths[0], tx_paths[1]);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");

	ret = rte_vdev_init("net_pcap_devinfo", devargs);
	TEST_ASSERT_SUCCESS(ret, "Failed to create pcap PMD: %s", rte_strerror(-ret));

	ret = rte_eth_dev_get_port_by_name("net_pcap_devinfo", &port_id);
	TEST_ASSERT_SUCCESS(ret, "Cannot find added pcap device");

	ret = rte_eth_dev_info_get(port_id, &dev_info);
	TEST_ASSERT_SUCCESS(ret, "Failed to get device info: %s", rte_strerror(-ret));

	printf("  Device info:\n");
	printf("    driver_name: %s\n", dev_info.driver_name);
	printf("    max_rx_queues: %u (expected: 3)\n", dev_info.max_rx_queues);
	printf("    max_tx_queues: %u (expected: 2)\n", dev_info.max_tx_queues);
	printf("    max_rx_pktlen: %u (expected: %u)\n", dev_info.max_rx_pktlen, expected_max_rx);
	printf("    max_mtu: %u (expected: %u)\n", dev_info.max_mtu, expected_max_mtu);

	/* Verify queue counts match number of pcap files */
	TEST_ASSERT_EQUAL(dev_info.max_rx_queues, 3U,
			  "max_rx_queues mismatch: expected 3, got %u", dev_info.max_rx_queues);
	TEST_ASSERT_EQUAL(dev_info.max_tx_queues, 2U,
			  "max_tx_queues mismatch: expected 2, got %u", dev_info.max_tx_queues);

	TEST_ASSERT_EQUAL(dev_info.max_rx_pktlen, expected_max_rx,
			  "max_rx_pktlen mismatch: expected %u, got %u",
			  expected_max_rx, dev_info.max_rx_pktlen);

	/* Verify max_mtu is snapshot_len minus ethernet header */
	TEST_ASSERT_EQUAL(dev_info.max_mtu, expected_max_mtu,
			  "max_mtu mismatch: expected %u, got %u",
			  expected_max_mtu, dev_info.max_mtu);

	rte_vdev_uninit("net_pcap_devinfo");

	/* Cleanup temp files */
	for (i = 0; i < 3; i++)
		remove_temp_file(rx_paths[i]);
	for (i = 0; i < 2; i++)
		remove_temp_file(tx_paths[i]);

	printf("Device info PASSED\n");
	return TEST_SUCCESS;
}

/* Both advertised MTU limits must pass ethdev frame length validation. */
static int
check_snaplen_limits(uint16_t port_id, uint32_t frame_len, uint16_t max_mtu)
{
	struct rte_eth_conf conf = { .rxmode.offloads = RTE_ETH_RX_OFFLOAD_SCATTER };
	struct rte_eth_dev_info info;
	uint16_t mtu;

	TEST_ASSERT_SUCCESS(rte_eth_dev_info_get(port_id, &info), "Cannot get device info");
	TEST_ASSERT_EQUAL(info.max_rx_pktlen, frame_len, "Expected frame limit %u, got %u",
			frame_len, info.max_rx_pktlen);
	TEST_ASSERT_EQUAL(info.max_mtu, max_mtu, "Expected MTU limit %u, got %u",
			max_mtu, info.max_mtu);
	const uint16_t limits[] = { info.min_mtu, info.max_mtu };

	for (unsigned int i = 0; i < RTE_DIM(limits); i++) {
		conf.rxmode.mtu = limits[i];
		TEST_ASSERT_SUCCESS(rte_eth_dev_configure(port_id, 1, 1, &conf),
				"Cannot configure advertised MTU %u", limits[i]);
		TEST_ASSERT_SUCCESS(rte_eth_dev_get_mtu(port_id, &mtu), "Cannot read port MTU");
		TEST_ASSERT_EQUAL(mtu, limits[i], "Expected MTU %u, got %u", limits[i], mtu);
	}
	return TEST_SUCCESS;
}

static int
test_snaplen(void)
{
	static const struct {
		uint32_t snaplen;
		uint32_t frame_len;
		uint16_t max_mtu;
	} cases[] = {
		{ RTE_ETHER_HDR_LEN, RTE_ETHER_MIN_LEN, 46 },
		{ 1514, RTE_ETHER_MAX_LEN, RTE_ETHER_MTU },
		{ 9000, 9004, 8986 },
		{ 65548, 65552, UINT16_MAX - 1 },
		{ 65549, 65553, UINT16_MAX },
		{ 65550, 65554, UINT16_MAX },
		{ 262144, 262148, UINT16_MAX },
	};
	const char *name = "net_pcap_snaplen";
	char args[2 * PATH_MAX + 64], rx_path[PATH_MAX], tx_path[PATH_MAX];
	uint16_t port_id;
	int ret = TEST_FAILED;

	TEST_ASSERT_SUCCESS(create_temp_path(rx_path, sizeof(rx_path), "pcap_snaplen_rx"),
			"Cannot create Rx path");
	if (create_temp_path(tx_path, sizeof(tx_path), "pcap_snaplen_tx") != 0)
		goto remove_rx;
	if (create_test_pcap(rx_path, 1) != 0)
		goto out;
	for (unsigned int i = 0; i < RTE_DIM(cases); i++) {
		snprintf(args, sizeof(args), "rx_pcap=%s,tx_pcap=%s,snaplen=%u",
				rx_path, tx_path, cases[i].snaplen);
		if (create_pcap_vdev(name, args, &port_id) != 0)
			goto out;
		int rc = check_snaplen_limits(port_id, cases[i].frame_len, cases[i].max_mtu);

		if (rte_vdev_uninit(name) != 0 || rc != 0)
			goto out;
	}
	ret = TEST_SUCCESS;
out:
	remove_temp_file(tx_path);
remove_rx:
	remove_temp_file(rx_path);
	return ret;
}

/*
 * Test: Snapshot length truncation behavior
 *
 * This test verifies that packets larger than snaplen are properly truncated
 * when written to pcap files:
 * 1. caplen in pcap header is limited to snaplen
 * 2. len in pcap header preserves original packet length
 * 3. Only snaplen bytes of data are written
 */
static int
test_snaplen_truncation(void)
{
	struct rte_mbuf *mbufs[NUM_PACKETS];
	char devargs[512];
	char tx_path[PATH_MAX];
	uint16_t port_id;
	int ret, nb_tx, nb_gen;
	unsigned int pkt_count;
	const uint32_t test_snaplen = RTE_ETHER_HDR_LEN;
	const uint8_t pkt_size = 200;

	printf("Testing snaplen truncation behavior\n");

	/* Create temp TX file */
	TEST_ASSERT(create_temp_path(tx_path, sizeof(tx_path), "pcap_trunc_tx") == 0,
		    "Failed to create TX temp path");

	/* Create device with small snaplen */
	ret = snprintf(devargs, sizeof(devargs), "tx_pcap=%s,snaplen=%u",
		 tx_path, test_snaplen);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");

	ret = rte_vdev_init("net_pcap_trunc", devargs);
	TEST_ASSERT_SUCCESS(ret, "Failed to create pcap PMD: %s", rte_strerror(-ret));

	ret = rte_eth_dev_get_port_by_name("net_pcap_trunc", &port_id);
	TEST_ASSERT_SUCCESS(ret, "Cannot find added pcap device");

	TEST_ASSERT(setup_pcap_port(port_id) == 0, "Failed to setup port");

	/* Generate packets larger than snaplen */
	nb_gen = generate_test_packets(mp, mbufs, NUM_PACKETS, pkt_size);
	TEST_ASSERT_EQUAL(nb_gen, NUM_PACKETS,
			  "Failed to generate packets: got %d, expected %d", nb_gen, NUM_PACKETS);

	printf("  Sending %d packets of size %u with snaplen=%u\n",
	       NUM_PACKETS, pkt_size, test_snaplen);

	/* Transmit packets */
	nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, NUM_PACKETS);
	TEST_ASSERT_EQUAL(nb_tx, NUM_PACKETS,
			  "TX burst failed: sent %u/%d", nb_tx, NUM_PACKETS);

	cleanup_pcap_vdev("net_pcap_trunc", port_id);

	/* Verify truncation in output file */
	ret = verify_pcap_truncation(tx_path, test_snaplen, pkt_size, &pkt_count);
	TEST_ASSERT_SUCCESS(ret, "Truncation verification failed");
	TEST_ASSERT_EQUAL(pkt_count, (unsigned int)NUM_PACKETS,
			  "Packet count mismatch: got %u, expected %d",
			  pkt_count, NUM_PACKETS);

	printf("  Verified %u packets: caplen=%u, len=%u\n",
	       pkt_count, test_snaplen, pkt_size);

	/* Cleanup */
	remove_temp_file(tx_path);

	printf("Snaplen truncation test PASSED\n");
	return TEST_SUCCESS;
}

/*
 * Test: Snapshot length truncation with multi-segment mbufs
 *
 * This test verifies that the dumper path correctly truncates
 * non-contiguous (multi-segment) mbufs when the total packet length
 * exceeds the configured snaplen.  It exercises the RTE_MIN(len, snaplen)
 * cap in the TX dumper by ensuring:
 *
 * 1. caplen in the pcap header equals snaplen (not pkt_len)
 * 2. len in the pcap header preserves the original packet length
 * 3. Truncation works when the snaplen boundary falls mid-chain
 */
static int
test_snaplen_truncation_multiseg(void)
{
	struct rte_mbuf *mbufs[MAX_PKT_BURST];
	char devargs[512];
	char tx_path[PATH_MAX];
	uint16_t port_id;
	int ret, nb_tx;
	unsigned int i, pkt_count;
	const uint32_t test_snaplen = 100;
	const uint32_t pkt_size = 300;
	const uint16_t seg_size = 64;
	const unsigned int num_pkts = 8;

	printf("Testing snaplen truncation with multi-segment mbufs\n");

	/* Create temp TX file */
	TEST_ASSERT(create_temp_path(tx_path, sizeof(tx_path),
				     "pcap_trunc_ms") == 0,
		    "Failed to create TX temp path");

	/* Create device with small snaplen */
	ret = snprintf(devargs, sizeof(devargs), "tx_pcap=%s,snaplen=%u",
		       tx_path, test_snaplen);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");

	TEST_ASSERT(create_pcap_vdev("net_pcap_trunc_ms", devargs,
				     &port_id) == 0,
		    "Failed to create TX vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0, "Failed to setup port");

	/*
	 * Allocate multi-segment mbufs.  With seg_size=64 and pkt_size=300,
	 * each mbuf will have 5 segments (4×64 + 1×44).  The snaplen of 100
	 * falls partway through the second segment, forcing the dumper to
	 * stop writing in the middle of the chain.
	 */
	for (i = 0; i < num_pkts; i++) {
		mbufs[i] = alloc_multiseg_mbuf(pkt_size, seg_size,
					       (uint8_t)(0xA0 + i));
		if (mbufs[i] == NULL) {
			while (i > 0)
				rte_pktmbuf_free(mbufs[--i]);
			cleanup_pcap_vdev("net_pcap_trunc_ms", port_id);
			remove_temp_file(tx_path);
			return TEST_FAILED;
		}
	}

	printf("  Sending %u packets: pkt_len=%u, seg_size=%u (%u segs), snaplen=%u\n",
	       num_pkts, pkt_size, seg_size, mbufs[0]->nb_segs, test_snaplen);

	/* Verify mbufs are actually multi-segment */
	TEST_ASSERT(mbufs[0]->nb_segs > 1,
		    "Expected multi-segment mbufs, got %u segment(s)",
		    mbufs[0]->nb_segs);

	/* Transmit packets */
	nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, num_pkts);

	/* Free any unsent mbufs */
	for (i = nb_tx; i < num_pkts; i++)
		rte_pktmbuf_free(mbufs[i]);

	TEST_ASSERT_EQUAL(nb_tx, (int)num_pkts,
			  "TX burst failed: sent %d/%u", nb_tx, num_pkts);

	cleanup_pcap_vdev("net_pcap_trunc_ms", port_id);

	/* Verify truncation in output file */
	ret = verify_pcap_truncation(tx_path, test_snaplen, pkt_size,
				     &pkt_count);
	TEST_ASSERT_SUCCESS(ret, "Truncation verification failed");
	TEST_ASSERT_EQUAL(pkt_count, num_pkts,
			  "Packet count mismatch: got %u, expected %u",
			  pkt_count, num_pkts);

	printf("  Verified %u packets: caplen=%u, len=%u\n",
	       pkt_count, test_snaplen, pkt_size);

	remove_temp_file(tx_path);

	printf("Snaplen truncation multi-segment test PASSED\n");
	return TEST_SUCCESS;
}


/*
 * Test: Timestamps in infinite RX mode
 *
 * This test verifies that timestamp offload works correctly when combined
 * with infinite_rx mode. Since infinite_rx generates packets on-the-fly,
 * timestamps should reflect the current time rather than pcap file timestamps.
 */
static int
test_timestamp_infinite_rx(void)
{
	struct rte_mbuf *mbufs[MAX_PKT_BURST];
	struct rte_eth_conf port_conf = {
		.rxmode.offloads = RTE_ETH_RX_OFFLOAD_TIMESTAMP,
	};
	char ts_inf_pcap_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	unsigned int total_rx = 0;
	unsigned int ts_count = 0;
	int iter, attempts, ret;
	rte_mbuf_timestamp_t first_ts = 0;
	rte_mbuf_timestamp_t last_ts = 0;

	printf("Testing timestamps with infinite RX mode\n");

	/* Initialize timestamp dynamic field access */
	if (timestamp_dynfield_offset < 0) {
		ret = timestamp_init();
		if (ret != 0) {
			printf("Timestamp dynfield not available, skipping\n");
			return TEST_SKIPPED;
		}
	}

	/* Create simple pcap file */
	TEST_ASSERT(create_temp_path(ts_inf_pcap_path, sizeof(ts_inf_pcap_path),
				     "pcap_ts_inf") == 0,
		    "Failed to create temp file path");

	TEST_ASSERT(create_test_pcap(ts_inf_pcap_path, NUM_PACKETS) == 0,
		    "Failed to create test pcap file");

	/* Create vdev with infinite_rx enabled */
	ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s,infinite_rx=1", ts_inf_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	ret = rte_vdev_init("net_pcap_ts_inf", devargs);
	TEST_ASSERT(ret == 0, "Failed to create infinite RX vdev: %s", rte_strerror(-ret));

	ret = rte_eth_dev_get_port_by_name("net_pcap_ts_inf", &port_id);
	TEST_ASSERT(ret == 0, "Failed to get port ID");

	/* Configure with timestamp offload enabled and start */
	TEST_ASSERT(setup_pcap_port_conf(port_id, &port_conf) == 0,
		    "Failed to setup port with timestamps");

	/* Read packets */
	for (iter = 0; iter < 3 && total_rx < NUM_PACKETS * 2; iter++) {
		for (attempts = 0; attempts < 100 && total_rx < NUM_PACKETS * 2; attempts++) {
			uint16_t nb_rx = rte_eth_rx_burst(port_id, 0, mbufs, MAX_PKT_BURST);

			for (uint16_t i = 0; i < nb_rx; i++) {
				if (mbuf_has_timestamp(mbufs[i])) {
					rte_mbuf_timestamp_t ts = mbuf_timestamp_get(mbufs[i]);

					if (ts_count == 0)
						first_ts = ts;
					last_ts = ts;
					ts_count++;
				}
			}

			if (nb_rx > 0)
				rte_pktmbuf_free_bulk(mbufs, nb_rx);
			total_rx += nb_rx;

			if (nb_rx == 0)
				rte_delay_us_sleep(100);
		}
	}

	rte_eth_dev_stop(port_id);
	rte_vdev_uninit("net_pcap_ts_inf");
	remove_temp_file(ts_inf_pcap_path);

	TEST_ASSERT(total_rx >= NUM_PACKETS * 2,
		    "Infinite RX: got %u packets, need >= %d", total_rx, NUM_PACKETS * 2);

	TEST_ASSERT_EQUAL(ts_count, total_rx,
			  "Timestamp missing: only %u/%u packets have timestamps",
			  ts_count, total_rx);

	/* Timestamps should be monotonically increasing (current time) */
	TEST_ASSERT(last_ts >= first_ts,
		    "Timestamps not monotonic: first=%" PRIu64 " last=%" PRIu64,
		    first_ts, last_ts);

	printf("Timestamp infinite RX PASSED: %u packets with valid timestamps\n", total_rx);
	return TEST_SUCCESS;
}

/*
 * Test suite setup
 */
static int
test_setup(void)
{
	/* Generate random source MAC address */
	rte_eth_random_addr(src_mac.addr_bytes);

	mp = rte_pktmbuf_pool_create("pcap_test_pool", NB_MBUF, 32, 0,
				     RTE_MBUF_DEFAULT_BUF_SIZE,
				     rte_socket_id());
	TEST_ASSERT_NOT_NULL(mp, "Failed to create mempool");

	return 0;
}


/*
 * Test: Oversized packets are dropped when scatter is disabled
 *
 * Use the default mempool (buf_size ~2048) without scatter enabled.
 * Read a pcap file containing packets larger than the mbuf data room.
 * Verify that oversized packets are dropped and counted as errors.
 */
static int
test_scatter_drop_oversized(void)
{
	struct rte_eth_conf port_conf;
	struct rte_eth_stats stats;
	struct rte_mbuf *mbufs[NUM_PACKETS];
	char rx_pcap_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	unsigned int received;
	int ret;
	const unsigned int num_pkts = 16;

	printf("Testing scatter: oversized packets dropped without scatter\n");

	TEST_ASSERT(create_temp_path(rx_pcap_path, sizeof(rx_pcap_path),
				     "pcap_scat_drop") == 0,
		    "Failed to create temp file path");

	/*
	 * Create pcap with jumbo packets (9000 bytes) that exceed the
	 * default mbuf data room (~2048 bytes). Without scatter enabled,
	 * these should be dropped at receive time.
	 */
	TEST_ASSERT(create_sized_pcap(rx_pcap_path, num_pkts,
				      PKT_SIZE_JUMBO) == 0,
		    "Failed to create jumbo pcap file");

	ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s", rx_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	ret = rte_vdev_init("net_pcap_scat_drop", devargs);
	TEST_ASSERT(ret == 0, "Failed to create vdev: %s", rte_strerror(-ret));

	ret = rte_eth_dev_get_port_by_name("net_pcap_scat_drop", &port_id);
	TEST_ASSERT(ret == 0, "Failed to get port ID");

	/* Configure without scatter - a full tagged frame fits in the default pool. */
	memset(&port_conf, 0, sizeof(port_conf));
	ret = rte_eth_dev_configure(port_id, 1, 1, &port_conf);
	TEST_ASSERT(ret == 0, "Failed to configure port: %s", rte_strerror(-ret));

	ret = rte_eth_rx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL, mp);
	TEST_ASSERT(ret == 0, "rx_queue_setup failed: %s", rte_strerror(-ret));

	ret = rte_eth_tx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL);
	TEST_ASSERT(ret == 0, "tx_queue_setup failed: %s", rte_strerror(-ret));

	ret = rte_eth_dev_start(port_id);
	TEST_ASSERT(ret == 0, "Failed to start port: %s", rte_strerror(-ret));

	ret = rte_eth_stats_reset(port_id);
	TEST_ASSERT(ret == 0, "Failed to reset stats");

	/*
	 * Read all packets. The pcap file has 9000-byte packets but
	 * scatter is not enabled. They should all be dropped.
	 */
	receive_packets(port_id, mbufs, num_pkts, &received);
	rte_pktmbuf_free_bulk(mbufs, received);

	ret = rte_eth_stats_get(port_id, &stats);
	TEST_ASSERT(ret == 0, "Failed to get stats");

	printf("  Received %u packets, errors=%" PRIu64 "\n",
	       received, stats.ierrors);

	TEST_ASSERT_EQUAL(received, 0U,
			  "Expected 0 received packets without scatter, got %u",
			  received);
	TEST_ASSERT_EQUAL(stats.ierrors, (uint64_t)num_pkts,
			  "Expected %u errors for oversized packets, got %" PRIu64,
			  num_pkts, stats.ierrors);

	cleanup_pcap_vdev("net_pcap_scat_drop", port_id);
	remove_temp_file(rx_pcap_path);

	printf("Scatter drop oversized PASSED: %" PRIu64 " packets dropped\n",
	       stats.ierrors);
	return TEST_SUCCESS;
}

/*
 * Test: Jumbo packets are scattered when scatter is enabled
 *
 * With scatter enabled and a normal mempool, read jumbo-sized packets
 * from a pcap file. Verify they arrive as multi-segment mbufs with
 * correct total length.
 */
static int
test_scatter_jumbo_rx(void)
{
	struct rte_mbuf *mbufs[NUM_PACKETS];
	struct rte_eth_conf port_conf;
	char rx_pcap_path[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	unsigned int received, i;
	unsigned int multiseg_count = 0;
	int ret;
	const unsigned int num_pkts = 16;

	printf("Testing scatter: jumbo RX with scatter enabled\n");

	TEST_ASSERT(create_temp_path(rx_pcap_path, sizeof(rx_pcap_path),
				     "pcap_scat_jumbo") == 0,
		    "Failed to create temp file path");
	TEST_ASSERT(create_sized_pcap(rx_pcap_path, num_pkts,
				      PKT_SIZE_JUMBO) == 0,
		    "Failed to create jumbo pcap file");

	ret = snprintf(devargs, sizeof(devargs), "rx_pcap=%s", rx_pcap_path);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	ret = rte_vdev_init("net_pcap_scat_jumbo", devargs);
	TEST_ASSERT(ret == 0, "Failed to create vdev: %s", rte_strerror(-ret));

	ret = rte_eth_dev_get_port_by_name("net_pcap_scat_jumbo", &port_id);
	TEST_ASSERT(ret == 0, "Failed to get port ID");

	/* Configure WITH scatter enabled */
	memset(&port_conf, 0, sizeof(port_conf));
	port_conf.rxmode.offloads = RTE_ETH_RX_OFFLOAD_SCATTER;
	ret = rte_eth_dev_configure(port_id, 1, 1, &port_conf);
	TEST_ASSERT(ret == 0, "Failed to configure port: %s", rte_strerror(-ret));

	ret = rte_eth_rx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL, mp);
	TEST_ASSERT(ret == 0, "rx_queue_setup failed: %s", rte_strerror(-ret));

	ret = rte_eth_tx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL);
	TEST_ASSERT(ret == 0, "tx_queue_setup failed: %s", rte_strerror(-ret));

	ret = rte_eth_dev_start(port_id);
	TEST_ASSERT(ret == 0, "Failed to start port: %s", rte_strerror(-ret));

	receive_packets(port_id, mbufs, num_pkts, &received);
	TEST_ASSERT_EQUAL(received, num_pkts,
			  "Received %u packets, expected %u", received, num_pkts);

	for (i = 0; i < received; i++) {
		uint32_t pkt_len = rte_pktmbuf_pkt_len(mbufs[i]);
		uint16_t nb_segs = mbufs[i]->nb_segs;

		TEST_ASSERT_EQUAL(pkt_len, PKT_SIZE_JUMBO,
				  "Packet %u: size %u, expected %u",
				  i, pkt_len, PKT_SIZE_JUMBO);

		if (nb_segs > 1)
			multiseg_count++;
	}

	rte_pktmbuf_free_bulk(mbufs, received);
	cleanup_pcap_vdev("net_pcap_scat_jumbo", port_id);
	remove_temp_file(rx_pcap_path);

	/* Jumbo packets should require multiple segments */
	TEST_ASSERT(multiseg_count > 0,
		    "Expected multi-segment mbufs for jumbo packets");

	printf("Scatter jumbo RX PASSED: %u/%u packets were multi-segment\n",
	       multiseg_count, received);
	return TEST_SUCCESS;
}

/* Leave too few mbufs for a replay burst or for the tail of a jumbo packet. */
static int
check_rx_nombuf(bool replay)
{
	const char *name = "net_pcap_nombuf";
	struct rte_eth_conf conf = {0};
	struct rte_eth_stats failed, recovered;
	struct rte_mbuf *held[4], *pkts[4];
	struct rte_mempool *pool;
	char args[PATH_MAX + 64], path[PATH_MAX];
	uint16_t port_id, n;
	int ret = TEST_FAILED;

	TEST_ASSERT_SUCCESS(create_temp_path(path, sizeof(path), "pcap_nombuf"),
			"Cannot create temporary path");
	if (create_sized_pcap(path, 2, replay ? PKT_SIZE_SMALL : PKT_SIZE_JUMBO) != 0)
		goto remove;
	pool = rte_pktmbuf_pool_create("pcap_nombuf", 7, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE,
			rte_socket_id());
	if (pool == NULL)
		goto remove;

	snprintf(args, sizeof(args), "rx_pcap=%s,infinite_rx=%u", path, replay ? 1U : 0U);
	if (create_pcap_vdev(name, args, &port_id) != 0)
		goto free_pool;
	if (!replay)
		conf.rxmode.offloads = RTE_ETH_RX_OFFLOAD_SCATTER;
	if (rte_eth_dev_configure(port_id, 1, 0, &conf) != 0 ||
			rte_eth_rx_queue_setup(port_id, 0, RING_SIZE, SOCKET0, NULL, pool) != 0 ||
			rte_eth_dev_start(port_id) != 0 ||
			rte_pktmbuf_alloc_bulk(pool, held, RTE_DIM(held)) != 0)
		goto cleanup;
	n = rte_eth_rx_burst(port_id, 0, pkts, RTE_DIM(pkts));
	rte_pktmbuf_free_bulk(held, RTE_DIM(held));
	rte_pktmbuf_free_bulk(pkts, n);
	if (n != 0 || rte_eth_stats_get(port_id, &failed) != 0 ||
			rte_eth_stats_reset(port_id) != 0)
		goto cleanup;

	n = rte_eth_rx_burst(port_id, 0, pkts, RTE_DIM(pkts));
	rte_pktmbuf_free_bulk(pkts, n);
	if (n == (replay ? RTE_DIM(pkts) : 1) && rte_eth_stats_get(port_id, &recovered) == 0)
		ret = TEST_SUCCESS;
cleanup:
	cleanup_pcap_vdev(name, port_id);
free_pool:
	if (!rte_mempool_full(pool))
		ret = TEST_FAILED;
	rte_mempool_free(pool);
remove:
	remove_temp_file(path);
	TEST_ASSERT_SUCCESS(ret, "Rx setup, recovery or cleanup failed");
	TEST_ASSERT_EQUAL(failed.rx_nombuf, replay ? RTE_DIM(pkts) : 1,
			"Got %" PRIu64 " allocation failures, %" PRIu64 " packet errors",
			failed.rx_nombuf, failed.ierrors);
	TEST_ASSERT(failed.ipackets == 0 && failed.ierrors == 0, "Unexpected packet count");
	TEST_ASSERT(recovered.ipackets == n && recovered.rx_nombuf == 0 &&
			recovered.ierrors == 0, "Incorrect counters after recovery");
	return TEST_SUCCESS;
}

static int
test_rx_nombuf(void)
{
	int replay = check_rx_nombuf(true);
	int scatter = check_rx_nombuf(false);

	TEST_ASSERT_SUCCESS(replay, "Replay allocation failure");
	TEST_ASSERT_SUCCESS(scatter, "Scatter allocation failure");
	return TEST_SUCCESS;
}

/* The record length can exceed 16 bits even though each segment cannot. */
static int
test_large_record_rx(void)
{
	const struct rte_eth_conf conf = {
		.rxmode.offloads = RTE_ETH_RX_OFFLOAD_SCATTER,
	};
	const char *name = "net_pcap_large";
	const uint32_t length = 128 * 1024;
	char args[PATH_MAX + 64], path[PATH_MAX];
	uint32_t pkt_len = 0, copied = 0;
	struct rte_mbuf *pkt;
	uint16_t port_id;

	TEST_ASSERT_SUCCESS(create_temp_path(path, sizeof(path), "pcap_large"),
			"Cannot create large record file");
	snprintf(args, sizeof(args), "tx_pcap=%s,snaplen=%u", path, length);
	if (create_pcap_vdev(name, args, &port_id) != 0)
		goto remove;
	if (setup_pcap_port(port_id) != 0)
		goto cleanup;
	pkt = alloc_jumbo_mbuf(length, 0x5a);
	if (pkt == NULL)
		goto cleanup;
	if (rte_eth_tx_burst(port_id, 0, &pkt, 1) == 0) {
		rte_pktmbuf_free(pkt);
		goto cleanup;
	}
	cleanup_pcap_vdev(name, port_id);

	snprintf(args, sizeof(args), "rx_pcap=%s,snaplen=%u", path, length);
	if (create_pcap_vdev(name, args, &port_id) != 0)
		goto remove;
	if (setup_pcap_port_conf(port_id, &conf) != 0 ||
			rte_eth_rx_burst(port_id, 0, &pkt, 1) != 1)
		goto cleanup;
	pkt_len = rte_pktmbuf_pkt_len(pkt);
	for (struct rte_mbuf *seg = pkt; seg != NULL; seg = seg->next)
		copied += rte_pktmbuf_data_len(seg);
	rte_pktmbuf_free(pkt);
cleanup:
	cleanup_pcap_vdev(name, port_id);
remove:
	remove_temp_file(path);
	TEST_ASSERT_EQUAL(pkt_len, length, "Rx packet length %u, expected %u", pkt_len, length);
	TEST_ASSERT_EQUAL(copied, length, "Rx chain contains %u of %u bytes", copied, length);
	return TEST_SUCCESS;
}

/*
 * Test: Asymmetric rx_iface/tx_iface mode
 *
 * Verifies that the rx_iface= and tx_iface= devargs work when
 * specified separately, which exercises a distinct code path from
 * the symmetric iface= mode.
 */
static int
test_rx_tx_iface(void)
{
	struct rte_mbuf *mbufs[MAX_PKT_BURST];
	char devargs[256];
	uint16_t port_id;
	const char *iface;
	int ret, nb_tx, nb_pkt;

	printf("Testing asymmetric rx_iface/tx_iface mode\n");

	iface = find_test_iface(false);
	if (iface == NULL) {
		printf("No suitable interface, skipping\n");
		return TEST_SKIPPED;
	}
	printf("Using interface: %s\n", iface);

	ret = snprintf(devargs, sizeof(devargs),
		       "rx_iface=%s,tx_iface=%s", iface, iface);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	if (rte_vdev_init("net_pcap_rxtx_iface", devargs) < 0) {
		printf("Cannot create rx_iface/tx_iface vdev (needs root?), skipping\n");
		return TEST_SKIPPED;
	}

	ret = rte_eth_dev_get_port_by_name("net_pcap_rxtx_iface", &port_id);
	TEST_ASSERT(ret == 0, "Failed to get port ID");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup port");

	/* Transmit some packets to verify TX path works */
	nb_pkt = generate_test_packets(mp, mbufs, MAX_PKT_BURST,
				       PACKET_BURST_GEN_PKT_LEN);
	TEST_ASSERT(nb_pkt > 0, "Failed to generate packets");

	nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, nb_pkt);
	if (nb_tx < nb_pkt)
		rte_pktmbuf_free_bulk(&mbufs[nb_tx], nb_pkt - nb_tx);

	/* RX burst to exercise the receive path (may or may not get packets) */
	{
		uint16_t nb_rx = rte_eth_rx_burst(port_id, 0, mbufs, MAX_PKT_BURST);
		if (nb_rx > 0)
			rte_pktmbuf_free_bulk(mbufs, nb_rx);
	}

	cleanup_pcap_vdev("net_pcap_rxtx_iface", port_id);

	printf("rx_iface/tx_iface PASSED: sent %d packets\n", nb_tx);
	return TEST_SUCCESS;
}

/*
 * Test: rx_iface_in direction filtering
 *
 * Verifies that rx_iface_in= sets pcap direction to PCAP_D_IN,
 * which filters out outgoing packets. Reopen the interface to exercise
 * direction selection on both probe and restart.
 */
static int
test_rx_iface_in(void)
{
	struct rte_mbuf *mbufs[MAX_PKT_BURST];
	char devargs[256];
	uint16_t port_id;
	const char *iface;
	int ret, nb_pkt, nb_tx;

	printf("Testing rx_iface_in direction filtering\n");

	iface = find_test_iface(false);
	if (iface == NULL) {
		printf("No suitable interface, skipping\n");
		return TEST_SKIPPED;
	}
	printf("Using interface: %s\n", iface);

	ret = snprintf(devargs, sizeof(devargs),
		       "rx_iface_in=%s,tx_iface=%s", iface, iface);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	if (rte_vdev_init("net_pcap_iface_in", devargs) < 0) {
		printf("Cannot create rx_iface_in vdev (needs root?), skipping\n");
		return TEST_SKIPPED;
	}

	ret = rte_eth_dev_get_port_by_name("net_pcap_iface_in", &port_id);
	TEST_ASSERT(ret == 0, "Failed to get port ID");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup port");
	ret = rte_eth_dev_stop(port_id);
	if (ret == 0)
		ret = rte_eth_dev_start(port_id);
	if (ret != 0) {
		cleanup_pcap_vdev("net_pcap_iface_in", port_id);
		TEST_ASSERT_SUCCESS(ret, "Failed to reopen rx_iface_in port");
	}

	/*
	 * Send packets on the TX side. With rx_iface_in (PCAP_D_IN),
	 * our own transmitted packets should NOT appear on the RX side
	 * because they are outgoing, not incoming.
	 */
	nb_pkt = generate_test_packets(mp, mbufs, MAX_PKT_BURST,
				       PACKET_BURST_GEN_PKT_LEN);
	TEST_ASSERT(nb_pkt > 0, "Failed to generate packets");

	nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, nb_pkt);
	if (nb_tx < nb_pkt)
		rte_pktmbuf_free_bulk(&mbufs[nb_tx], nb_pkt - nb_tx);

	/* Small delay then try to receive - should get 0 (our own TX filtered) */
	rte_delay_us_sleep(50 * 1000);
	{
		uint16_t nb_rx = rte_eth_rx_burst(port_id, 0, mbufs, MAX_PKT_BURST);
		if (nb_rx > 0) {
			printf("  Note: received %u packets (external traffic present)\n",
			       nb_rx);
			rte_pktmbuf_free_bulk(mbufs, nb_rx);
		} else {
			printf("  No packets received (TX correctly filtered by PCAP_D_IN)\n");
		}
	}

	cleanup_pcap_vdev("net_pcap_iface_in", port_id);

	printf("rx_iface_in PASSED: direction filtering exercised\n");
	return TEST_SUCCESS;
}

/*
 * Test: Per-queue start and stop
 *
 * Verifies that rx_queue_start/stop and tx_queue_start/stop API calls
 * succeed and return correct status. Note: the pcap PMD burst functions
 * do not check queue state in the fast path, so this test validates
 * the API plumbing rather than burst-level gating.
 */
static int
test_queue_start_stop(void)
{
	char rx_pcap_path[PATH_MAX];
	char tx_pcap_path_local[PATH_MAX];
	char devargs[256];
	uint16_t port_id;
	int ret;

	printf("Testing per-queue start/stop\n");

	TEST_ASSERT(create_temp_path(rx_pcap_path, sizeof(rx_pcap_path),
				     "pcap_qss_rx") == 0,
		    "Failed to create RX temp path");
	TEST_ASSERT(create_temp_path(tx_pcap_path_local, sizeof(tx_pcap_path_local),
				     "pcap_qss_tx") == 0,
		    "Failed to create TX temp path");
	TEST_ASSERT(create_test_pcap(rx_pcap_path, NUM_PACKETS) == 0,
		    "Failed to create test pcap");

	ret = snprintf(devargs, sizeof(devargs),
		       "rx_pcap=%s,tx_pcap=%s", rx_pcap_path, tx_pcap_path_local);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	TEST_ASSERT(create_pcap_vdev("net_pcap_qss", devargs, &port_id) == 0,
		    "Failed to create vdev");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup port");

	/* Stop RX queue */
	ret = rte_eth_dev_rx_queue_stop(port_id, 0);
	TEST_ASSERT(ret == 0, "Failed to stop RX queue: %s", rte_strerror(-ret));

	/* Restart RX queue */
	ret = rte_eth_dev_rx_queue_start(port_id, 0);
	TEST_ASSERT(ret == 0, "Failed to start RX queue: %s", rte_strerror(-ret));

	/* Stop TX queue */
	ret = rte_eth_dev_tx_queue_stop(port_id, 0);
	TEST_ASSERT(ret == 0, "Failed to stop TX queue: %s", rte_strerror(-ret));

	/* Restart TX queue */
	ret = rte_eth_dev_tx_queue_start(port_id, 0);
	TEST_ASSERT(ret == 0, "Failed to start TX queue: %s", rte_strerror(-ret));

	/* Verify burst still works after stop/start cycle */
	{
		struct rte_mbuf *mbufs[NUM_PACKETS];
		unsigned int received;

		receive_packets(port_id, mbufs, NUM_PACKETS, &received);
		TEST_ASSERT(received > 0,
			    "Expected packets after queue stop/start cycle, got 0");
		rte_pktmbuf_free_bulk(mbufs, received);
	}

	{
		struct rte_mbuf *mbufs[1];

		TEST_ASSERT(alloc_test_mbufs(mbufs, 1) == 0,
			    "Failed to allocate mbufs");
		int nb_tx = rte_eth_tx_burst(port_id, 0, mbufs, 1);
		TEST_ASSERT_EQUAL(nb_tx, 1,
				  "TX after queue stop/start cycle failed: sent %d/1",
				  nb_tx);
	}

	cleanup_pcap_vdev("net_pcap_qss", port_id);
	remove_temp_file(rx_pcap_path);
	remove_temp_file(tx_pcap_path_local);

	printf("Per-queue start/stop PASSED\n");
	return TEST_SUCCESS;
}

/*
 * Test: imissed statistic in interface mode
 *
 * Verifies that the imissed counter (based on pcap_stats kernel drops)
 * is accessible and starts at zero after stats reset. Kernel-level
 * drops are hard to trigger deterministically, so this test validates
 * the counter plumbing rather than forcing drops.
 */
static int
test_imissed_stat(void)
{
	struct rte_eth_stats stats;
	char devargs[256];
	uint16_t port_id;
	const char *iface;
	int ret;

	printf("Testing imissed statistic\n");

	iface = find_test_iface(false);
	if (iface == NULL) {
		printf("No suitable interface, skipping\n");
		return TEST_SKIPPED;
	}
	printf("Using interface: %s\n", iface);

	ret = snprintf(devargs, sizeof(devargs), "iface=%s", iface);
	TEST_ASSERT(ret > 0 && ret < (int)sizeof(devargs),
		    "devargs string truncated");
	if (rte_vdev_init("net_pcap_imissed", devargs) < 0) {
		printf("Cannot create iface vdev (needs root?), skipping\n");
		return TEST_SKIPPED;
	}

	ret = rte_eth_dev_get_port_by_name("net_pcap_imissed", &port_id);
	TEST_ASSERT(ret == 0, "Failed to get port ID");
	TEST_ASSERT(setup_pcap_port(port_id) == 0,
		    "Failed to setup port");

	/* Reset stats and verify imissed starts at zero */
	ret = rte_eth_stats_reset(port_id);
	TEST_ASSERT(ret == 0, "Failed to reset stats");

	ret = rte_eth_stats_get(port_id, &stats);
	TEST_ASSERT(ret == 0, "Failed to get stats");

	TEST_ASSERT_EQUAL(stats.imissed, 0U,
			  "imissed should be 0 after reset, got %"PRIu64,
			  stats.imissed);

	/* Do some RX bursts to exercise the pcap_stats path */
	{
		struct rte_mbuf *mbufs[MAX_PKT_BURST];
		int attempts;

		for (attempts = 0; attempts < 5; attempts++) {
			uint16_t nb_rx = rte_eth_rx_burst(port_id, 0,
							  mbufs, MAX_PKT_BURST);
			if (nb_rx > 0)
				rte_pktmbuf_free_bulk(mbufs, nb_rx);
		}
	}

	/* Query stats again - imissed should still be queryable */
	ret = rte_eth_stats_get(port_id, &stats);
	TEST_ASSERT(ret == 0, "Failed to get stats after RX");
	printf("  imissed=%"PRIu64" (kernel drops via pcap_stats)\n",
	       stats.imissed);

	cleanup_pcap_vdev("net_pcap_imissed", port_id);

	printf("imissed stat PASSED\n");
	return TEST_SUCCESS;
}

/*
 * Test suite teardown
 */
static void
test_teardown(void)
{
	/* Cleanup shared temp files */
	remove_temp_file(tx_pcap_path);

	rte_mempool_free(mp);
	mp = NULL;
}

static struct unit_test_suite test_pmd_pcap_suite = {
	.setup = test_setup,
	.teardown = test_teardown,
	.suite_name = "PCAP PMD Unit Test Suite",
	.unit_test_cases = {
		TEST_CASE(test_dev_info),
		TEST_CASE(test_invalid_streams),
		TEST_CASE(test_tx_to_file),
		TEST_CASE(test_vlan_insert_clone),
#ifndef RTE_EXEC_ENV_WINDOWS
		TEST_CASE(test_tx_write_error),
#endif
		TEST_CASE(test_rx_from_file),
		TEST_CASE(test_restart_failure),
		TEST_CASE(test_tx_varied_sizes),
		TEST_CASE(test_rx_varied_sizes),
		TEST_CASE(test_jumbo_rx),
		TEST_CASE(test_jumbo_tx),
		TEST_CASE(test_infinite_rx),
		TEST_CASE(test_infinite_rx_setup),
		TEST_CASE(test_vlan_strip),
		TEST_CASE(test_vlan_rx_room),
		TEST_CASE(test_tx_drop),
		TEST_CASE(test_stats),
		TEST_CASE(test_iface),
		TEST_CASE(test_link_status),
		TEST_CASE(test_lsc_iface),
		TEST_CASE(test_eof_rx),
		TEST_CASE(test_rx_timestamp),
		TEST_CASE(test_multi_tx_queue),
		TEST_CASE(test_multi_rx_queue_same_file),
		TEST_CASE(test_timestamp_infinite_rx),
		TEST_CASE(test_snaplen),
		TEST_CASE(test_snaplen_truncation),
		TEST_CASE(test_snaplen_truncation_multiseg),
		TEST_CASE(test_scatter_drop_oversized),
		TEST_CASE(test_scatter_jumbo_rx),
		TEST_CASE(test_rx_nombuf),
		TEST_CASE(test_large_record_rx),
		TEST_CASE(test_rx_tx_iface),
		TEST_CASE(test_rx_iface_in),
		TEST_CASE(test_queue_start_stop),
		TEST_CASE(test_imissed_stat),

		TEST_CASES_END()
	}
};

static int
test_pmd_pcap(void)
{
	return unit_test_suite_runner(&test_pmd_pcap_suite);
}

REGISTER_FAST_TEST(pcap_pmd_autotest, NOHUGE_OK, ASAN_OK, test_pmd_pcap);

#ifndef RTE_EXEC_ENV_WINDOWS
static const struct {
	const char *name;
	uint16_t rx;
	uint16_t tx;
	bool attach;
} mp_ports[] = {
#ifdef RTE_HAS_PCAP_DUMP_OPEN_APPEND
	{ "net_pcap_mp_tx", 0, 1, true },
	{ "net_pcap_mp_copy", 2, 2, true },
#else
	/* The primary can write, but the secondary must leave both files alone. */
	{ "net_pcap_mp_tx", 0, 1, false },
	{ "net_pcap_mp_copy", 0, 0, false },
#endif
	{ "net_pcap_mp_replay", 4, 4, true },
};

/* Each output has one writer. Only the primary transmits on the first port. */
int
test_pcap_secondary(void)
{
	int ret = TEST_SUCCESS;

	TEST_ASSERT_EQUAL(rte_eal_process_type(), RTE_PROC_SECONDARY, "Expected a secondary");
	TEST_ASSERT_SUCCESS(timestamp_init(), "No shared timestamp field");
	for (unsigned int i = 0; i < RTE_DIM(mp_ports); i++) {
		struct rte_mbuf *pkts[4];
		uint16_t port, n, sent;
		int err;

		err = rte_eth_dev_get_port_by_name(mp_ports[i].name, &port);
		if (err != (mp_ports[i].attach ? 0 : -ENODEV)) {
			printf("%s: unexpected port lookup result %d\n", mp_ports[i].name, err);
			ret = TEST_FAILED;
		}
		if (err != 0)
			continue;
		if (!mp_ports[i].attach)
			goto close;

		n = rte_eth_rx_burst(port, 0, pkts, RTE_DIM(pkts));
		if (n != mp_ports[i].rx) {
			printf("%s: unexpected Rx count %u\n", mp_ports[i].name, n);
			ret = TEST_FAILED;
		}
		if (mp_ports[i].rx == 0) {
			rte_pktmbuf_free_bulk(pkts, n);
			goto close;
		}
		for (uint16_t j = 0; j < n; j++) {
			if (!mbuf_has_timestamp(pkts[j]) ||
					pkts[j]->data_len != sizeof(test_packet) ||
					pkts[j]->pkt_len != sizeof(test_packet) ||
					memcmp(rte_pktmbuf_mtod(pkts[j], const void *),
						test_packet, sizeof(test_packet)) != 0) {
				ret = TEST_FAILED;
				continue;
			}
			uint64_t ts = mbuf_timestamp_get(pkts[j]);

			if (i == 1 ? ts != (uint64_t)j * NS_PER_S : ts == 0)
				ret = TEST_FAILED;
		}
		sent = rte_eth_tx_burst(port, 0, pkts, n);
		if (sent != n) {
			rte_pktmbuf_free_bulk(pkts + sent, n - sent);
			ret = TEST_FAILED;
		}
close:
		if (rte_eth_dev_close(port) != 0)
			ret = TEST_FAILED;
	}
	return ret;
}

static int
test_pcap_mp_streams(void)
{
	char input[PATH_MAX], output[PATH_MAX], copy[PATH_MAX];
	char args[RTE_DIM(mp_ports)][2 * PATH_MAX + 64];
	uint16_t ports[RTE_DIM(mp_ports)];
	struct rte_mbuf *pkt;
	unsigned int created = 0;
	char core[32];
	const char *const argv[] = {
		prgname, "--lcores", core, "--proc-type=secondary", "--no-pci", "--no-telemetry",
#if defined(RTE_EXEC_ENV_LINUX) || defined(RTE_EXEC_ENV_DARWIN)
		file_prefix_arg(),
#endif
	};
	int ret = TEST_FAILED;

	TEST_ASSERT_SUCCESS(process_lcore_arg(rte_get_main_lcore(), core, sizeof(core)),
			"No CPU assigned to the main lcore");

	TEST_ASSERT_SUCCESS(create_temp_path(input, sizeof(input), "pcap_mp_input"),
			"Cannot create input file");
	if (create_temp_path(output, sizeof(output), "pcap_mp_output") != 0)
		goto remove_input;
	if (create_temp_path(copy, sizeof(copy), "pcap_mp_copy") != 0)
		goto remove_output;
	if (create_test_pcap(input, 2) != 0)
		goto out;

	snprintf(args[0], sizeof(args[0]), "tx_pcap=%s", output);
	/* The combined arguments exceed the old 64-byte secondary buffer. */
	snprintf(args[1], sizeof(args[1]), "tx_pcap=%s,rx_pcap=%s,snaplen=2048,eof=1", copy, input);
	snprintf(args[2], sizeof(args[2]), "rx_pcap=%s,infinite_rx=1", input);
	for (unsigned int i = 0; i < RTE_DIM(ports); i++) {
		if (create_pcap_vdev(mp_ports[i].name, args[i], &ports[i]) != 0)
			goto out;
		created++;
		if (setup_pcap_port(ports[i]) != 0)
			goto out;
	}
	if (alloc_test_mbufs(&pkt, 1) != 0)
		goto out;
	if (rte_eth_tx_burst(ports[0], 0, &pkt, 1) != 1) {
		rte_pktmbuf_free(pkt);
		goto out;
	}

	ret = process_dup(argv, RTE_DIM(argv), "test_pcap_secondary");
	int primary_count = count_pcap_packets(output);
	int secondary_count = count_pcap_packets(copy);

	if (primary_count != 1 || secondary_count != mp_ports[1].tx) {
		printf("Expected 1 primary and %u secondary packets, got %d and %d\n",
				mp_ports[1].tx, primary_count, secondary_count);
		ret = TEST_FAILED;
	}
	for (unsigned int i = 0; i < created; i++) {
		bool eof = i == 1 && mp_ports[i].attach;
		uint16_t expected_link = eof ? RTE_ETH_LINK_DOWN : RTE_ETH_LINK_UP;
		struct rte_eth_rxq_info rx;
		struct rte_eth_txq_info tx;
		struct rte_eth_stats stats;
		struct rte_eth_link link;

		/* Only a secondary that read the copy input reached EOF. */
		if (rte_eth_link_get_nowait(ports[i], &link) != 0 ||
				link.link_status != expected_link) {
			printf("Incorrect link status on %s\n", mp_ports[i].name);
			ret = TEST_FAILED;
		}
		if (rte_eth_rx_queue_info_get(ports[i], 0, &rx) != 0 ||
				rte_eth_tx_queue_info_get(ports[i], 0, &tx) != 0 ||
				rx.queue_state != RTE_ETH_QUEUE_STATE_STARTED ||
				tx.queue_state != RTE_ETH_QUEUE_STATE_STARTED) {
			printf("Secondary stopped queues on %s\n", mp_ports[i].name);
			ret = TEST_FAILED;
		}
		if (rte_eth_stats_get(ports[i], &stats) != 0 || stats.ierrors != 0 ||
				stats.oerrors != 0 || stats.opackets != mp_ports[i].tx ||
				stats.ipackets != mp_ports[i].rx ||
				stats.ibytes != stats.ipackets * sizeof(test_packet) ||
				stats.obytes != stats.opackets * sizeof(test_packet)) {
			printf("Incorrect shared statistics on %s\n", mp_ports[i].name);
			ret = TEST_FAILED;
		}
	}
out:
	for (unsigned int i = 0; i < created; i++)
		cleanup_pcap_vdev(mp_ports[i].name, ports[i]);
	remove_temp_file(copy);
remove_output:
	remove_temp_file(output);
remove_input:
	remove_temp_file(input);
	TEST_ASSERT_SUCCESS(ret, "Secondary pcap stream handling failed");
	return TEST_SUCCESS;
}
#endif

static int
test_pcap_mp(void)
{
#ifdef RTE_EXEC_ENV_WINDOWS
	return TEST_SKIPPED;
#else
	static struct unit_test_suite suite = {
		.setup = test_setup,
		.teardown = test_teardown,
		.suite_name = "PCAP multiprocess tests",
		.unit_test_cases = {
			TEST_CASE(test_pcap_mp_streams),
			TEST_CASES_END()
		}
	};

	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY || rte_eth_dev_count_avail() != 0)
		return TEST_SKIPPED;
	ret = check_mp_support();
	if (ret != TEST_SUCCESS)
		return ret;
	return unit_test_suite_runner(&suite);
#endif
}

REGISTER_FAST_TEST(pcap_mp_autotest, NOHUGE_SKIP, ASAN_SKIP, test_pcap_mp);
