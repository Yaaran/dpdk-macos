/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * hostif-test [seconds] : be the other end of the HostIf interface for a while.
 * Answers every ARP request and every ICMP echo request it sees, whatever the
 * address, so that "ping <any address on the interface's subnet>" works.
 */
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <mach/mach.h>
#include <IOKit/IOKitLib.h>

#include "hostif_abi.h"

static io_connect_t conn;
static struct hostif_shared *sh;
static const uint8_t peer_mac[6] = { 0x02, 0x44, 0x50, 0x44, 0x4b, 0x02 };

/* Return one for an accepted frame, zero for a full ring, or a wakeup error. */
static int
to_host(const uint8_t *frame, uint32_t len)
{
	uint32_t head = __atomic_load_n(&sh->to_host.head, __ATOMIC_RELAXED);
	uint32_t tail = __atomic_load_n(&sh->to_host.tail, __ATOMIC_ACQUIRE);
	struct hostif_slot *slot;

	if (head - tail >= HOSTIF_SLOTS || len > HOSTIF_FRAME_MAX)
		return 0;
	slot = hostif_slot(sh, 0, head);
	memcpy(slot->data, frame, len);
	if (len < 60) {
		memset(slot->data + len, 0, 60 - len);
		len = 60;
	}
	slot->len = len;
	__atomic_store_n(&sh->to_host.head, head + 1, __ATOMIC_SEQ_CST);
	if (__atomic_exchange_n(&sh->host_sleeps, 0, __ATOMIC_SEQ_CST) != 0 &&
			IOConnectCallScalarMethod(conn, HOSTIF_KICK, NULL, 0, NULL, NULL) !=
			KERN_SUCCESS)
		return -1;
	return 1;
}

static uint16_t
checksum(const uint8_t *p, uint32_t len)
{
	uint32_t sum = 0;

	for (; len > 1; p += 2, len -= 2)
		sum += (uint32_t)p[0] << 8 | p[1];
	if (len)
		sum += (uint32_t)p[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

static int
answer(uint8_t *f, uint32_t len)
{
	static const uint8_t arp_request[] = { 8, 6, 0, 1, 8, 0, 6, 4, 0, 1 };

	if (len < 42 || len > HOSTIF_FRAME_MAX)
		return 0;
	if (memcmp(f + 12, arp_request, sizeof(arp_request)) == 0) {
		uint8_t target[4];

		/* ARP request: whoever is asked for is at peer_mac. */
		if (memcmp(f + 28, f + 38, 4) == 0)
			return 0; /* an announcement of its own address */
		memcpy(target, f + 38, 4);
		memcpy(f, f + 6, 6);
		memcpy(f + 6, peer_mac, 6);
		f[21] = 2;
		memcpy(f + 32, f + 22, 10);
		memcpy(f + 22, peer_mac, 6);
		memcpy(f + 28, target, 4);
		return to_host(f, 42);
	}
	if (f[12] == 0x08 && f[13] == 0 && (f[14] >> 4) == 4 && f[23] == 1) {
		uint32_t ihl = (f[14] & 15) * 4;
		uint32_t total = (uint32_t)f[16] << 8 | f[17];
		uint8_t *icmp;
		uint8_t ip[4];
		uint16_t sum;

		/* A complete datagram excludes Ethernet padding and fragments. */
		if (ihl < 20 || total < ihl + 8 || total > len - 14 ||
				(f[20] & 0x3f) != 0 || f[21] != 0)
			return 0;
		icmp = f + 14 + ihl;
		if (icmp[0] != 8 || icmp[1] != 0)
			return 0;

		/* ICMP echo request: send it back as the reply. */
		memcpy(f, f + 6, 6);
		memcpy(f + 6, peer_mac, 6);
		memcpy(ip, f + 26, 4);
		memcpy(f + 26, f + 30, 4);
		memcpy(f + 30, ip, 4);
		f[24] = f[25] = 0;
		sum = checksum(f + 14, ihl);
		f[24] = sum >> 8;
		f[25] = sum & 0xff;
		icmp[0] = 0;
		icmp[2] = icmp[3] = 0;
		sum = checksum(icmp, total - ihl);
		icmp[2] = sum >> 8;
		icmp[3] = sum & 0xff;
		return to_host(f, 14 + total);
	}
	return 0;
}

static int
parse_arg(const char *arg, int base, unsigned int max, unsigned int *result)
{
	char *end;
	unsigned long n;

	if (!isxdigit((unsigned char)*arg))
		return -1;
	errno = 0;
	n = strtoul(arg, &end, base);
	if (errno != 0 || end == arg || *end != '\0' || n > max)
		return -1;
	*result = (unsigned int)n;
	return 0;
}

int
main(int argc, char **argv)
{
	unsigned int seconds = 10, last = 1;
	uint64_t in[2], out[3], frames = 0, answered = 0, bytes = 0;
	uint32_t nout = 3;
	mach_vm_address_t at = 0;
	mach_vm_size_t size = 0;
	uint64_t start;
	io_service_t svc;
	kern_return_t kr;
	int status = EXIT_FAILURE;
	bool dev_exit = argc == 2 && strcmp(argv[1], "exit") == 0;

	if (argc > 3 || (argc > 1 && !dev_exit && parse_arg(argv[1], 10, UINT_MAX, &seconds) < 0) ||
			(argc == 3 && parse_arg(argv[2], 16, UINT8_MAX, &last) < 0)) {
		fprintf(stderr, "usage: hostif-test [seconds [last MAC byte in hex]] | exit\n");
		return EXIT_FAILURE;
	}

	svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceNameMatching(HOSTIF_SERVICE));
	if (svc == IO_OBJECT_NULL) {
		printf("no %s service: the driver is not running\n", HOSTIF_SERVICE);
		return 1;
	}
	kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
	IOObjectRelease(svc);
	if (kr != KERN_SUCCESS) {
		printf("cannot open the driver: 0x%x\n", kr);
		return 1;
	}
	if (dev_exit) {
		/* Development builds of the driver: end its process, so that a new version loads. */
		kr = IOConnectCallScalarMethod(conn, HOSTIF_DEV_EXIT, NULL, 0, NULL, NULL);
		printf("exit: kr 0x%x\n", kr);
		status = kr == KERN_SUCCESS ? EXIT_SUCCESS : EXIT_FAILURE;
		goto close_conn;
	}
	kr = IOConnectCallScalarMethod(conn, HOSTIF_INFO, NULL, 0, out, &nout);
	if (kr != KERN_SUCCESS || nout != 3 || out[0] != HOSTIF_ABI_VERSION ||
			out[1] != HOSTIF_SLOTS || out[2] != HOSTIF_SLOT_SIZE) {
		fprintf(stderr, "cannot confirm HostIf ring layout: 0x%x\n", kr);
		goto close_conn;
	}
	printf("info: kr 0x%x, abi %llu, %llu slots of %llu bytes\n", kr, out[0], out[1], out[2]);
	in[0] = 0x004b44504402ULL | (uint64_t)(last & 0xff) << 40; /* 02:44:50:44:4b:<last> */
	in[1] = 1000;
	kr = IOConnectCallScalarMethod(conn, HOSTIF_ATTACH, in, 2, NULL, NULL);
	printf("attach: kr 0x%x\n", kr);
	if (kr != KERN_SUCCESS)
		goto close_conn;
	kr = IOConnectMapMemory64(conn, HOSTIF_MEM_SHARED, mach_task_self(), &at,
			&size, kIOMapAnywhere);
	if (kr != KERN_SUCCESS) {
		printf("cannot map the rings: 0x%x\n", kr);
		goto close_conn;
	}
	sh = (struct hostif_shared *)at;
	if (sh == NULL || size < HOSTIF_SHARED_BYTES || sh->version != HOSTIF_ABI_VERSION ||
			sh->slots != HOSTIF_SLOTS || sh->slot_size != HOSTIF_SLOT_SIZE) {
		fprintf(stderr, "invalid HostIf ring mapping\n");
		goto unmap;
	}
	printf("rings at 0x%llx, %llu bytes, version %u\n", (unsigned long long)at,
		(unsigned long long)size, sh->version);
	start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
	while (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start < seconds * 1000000000ULL) {
		uint32_t tail = __atomic_load_n(&sh->from_host.tail, __ATOMIC_RELAXED);

		if (__atomic_load_n(&sh->from_host.head, __ATOMIC_ACQUIRE) == tail) {
			usleep(200);
			continue;
		}
		struct hostif_slot *slot = hostif_slot(sh, 1, tail);
		uint8_t frame[HOSTIF_FRAME_MAX];
		uint32_t len = slot->len;
		int ret;

		if (len <= HOSTIF_FRAME_MAX)
			memcpy(frame, slot->data, len);
		__atomic_store_n(&sh->from_host.tail, tail + 1, __ATOMIC_RELEASE);
		if (len < 14 || len > HOSTIF_FRAME_MAX)
			continue;
		if (frames < 5)
			printf("from macOS: %u bytes, to %02x:%02x:%02x:%02x:%02x:%02x type %02x%02x\n",
				len, frame[0], frame[1], frame[2], frame[3], frame[4], frame[5],
				frame[12], frame[13]);
		frames++;
		bytes += len;
		ret = answer(frame, len);
		if (ret < 0) {
			fprintf(stderr, "cannot wake the HostIf driver\n");
			goto unmap;
		}
		answered += ret;
	}
	printf("%llu frames (%llu bytes) from macOS, %llu answered; interface up %u, mtu %u, "
		"lost to macOS %llu, lost from macOS %llu\n", frames, bytes, answered,
		__atomic_load_n(&sh->if_up, __ATOMIC_RELAXED),
		__atomic_load_n(&sh->mtu, __ATOMIC_RELAXED),
		__atomic_load_n(&sh->drop_to_host, __ATOMIC_RELAXED),
		__atomic_load_n(&sh->drop_from_host, __ATOMIC_RELAXED));
	status = EXIT_SUCCESS;
unmap:
	if (IOConnectUnmapMemory64(conn, HOSTIF_MEM_SHARED, mach_task_self(), at) != KERN_SUCCESS)
		status = EXIT_FAILURE;
close_conn:
	if (IOServiceClose(conn) != KERN_SUCCESS)
		status = EXIT_FAILURE;
	return status;
}
