/* SPDX-License-Identifier: BSD-3-Clause */
/* What a process says to the HostIf driver. Shared by the driver and its clients. */
#ifndef HOSTIF_ABI_H
#define HOSTIF_ABI_H

#include <stdint.h>

#define HOSTIF_SERVICE "HostIfControl"
#define HOSTIF_ABI_VERSION 3

enum {
	HOSTIF_INFO = 0, /* out[0] abi version, out[1] slots in a ring, out[2] bytes in a slot */
	HOSTIF_ATTACH,   /* in: MAC address (first byte lowest), link speed in Mb/s, what the
	                  * card can do (HOSTIF_CAP_*, 0 unknown), 1 full or 0 half duplex. The process
	                  * becomes the other end of the interface with this address, which is
	                  * made if there is none yet, and the cable goes in. Map the memory after. */
	HOSTIF_LINK,     /* in: 1 up or 0 down, link speed in Mb/s, 1 full or 0 half duplex */
	HOSTIF_KICK,     /* frames are waiting in to_host and the driver said it sleeps */
	HOSTIF_DEV_EXIT = 100, /* development builds only: the driver's process ends */
};

/*
 * What the card behind an interface can do: macOS is shown these, and no
 * others, as the speeds to choose from. Told once, when the interface is made.
 */
#define HOSTIF_CAP_10_HALF   (1u << 0)
#define HOSTIF_CAP_10_FULL   (1u << 1)
#define HOSTIF_CAP_100_HALF  (1u << 2)
#define HOSTIF_CAP_100_FULL  (1u << 3)
#define HOSTIF_CAP_1G        (1u << 4)
#define HOSTIF_CAP_2_5G      (1u << 5)
#define HOSTIF_CAP_5G        (1u << 6)
#define HOSTIF_CAP_10G       (1u << 7)
#define HOSTIF_CAP_25G       (1u << 8)
#define HOSTIF_CAP_40G       (1u << 9)
#define HOSTIF_CAP_50G       (1u << 10)
#define HOSTIF_CAP_100G      (1u << 11)
#define HOSTIF_CAP_FLOW      (1u << 16) /* flow control */

/* Memory type for IOConnectMapMemory64(): struct hostif_shared, then the slots. */
#define HOSTIF_MEM_SHARED 0

#define HOSTIF_SLOTS 1024      /* a power of two */
#define HOSTIF_SLOT_SIZE 2048
#define HOSTIF_FRAME_MAX (HOSTIF_SLOT_SIZE - 8)

/*
 * The PMD supplies its atomic qualifier. DriverKit and the standalone client
 * use compiler atomic operations on the same fixed-width words.
 */
#ifndef HOSTIF_ATOMIC
#define HOSTIF_ATOMIC volatile
#endif

/*
 * One writer, one reader. The writer fills slot (head % slots) and adds one
 * to head; the reader takes slot (tail % slots) and adds one to tail. Both
 * count without end; head - tail is what is waiting.
 */
struct hostif_ring {
	HOSTIF_ATOMIC uint32_t head;
	uint32_t pad0[15];
	HOSTIF_ATOMIC uint32_t tail;
	uint32_t pad1[15];
};

struct hostif_slot {
	uint32_t len;
	uint32_t reserved;
	uint8_t data[HOSTIF_FRAME_MAX];
};

struct hostif_shared {
	uint32_t version;
	uint32_t slots;
	uint32_t slot_size;
	uint32_t mtu;                 /* as macOS has set it */
	HOSTIF_ATOMIC uint32_t host_sleeps; /* the next frame for macOS needs a KICK */
	HOSTIF_ATOMIC uint32_t if_up;       /* macOS has the interface up */
	/*
	 * What the user chose for the link in macOS, for the process to do to
	 * the card: want_seq goes up at each choice. Speed in Mb/s, 0 for
	 * automatic; duplex 1 full, 0 half (only below 1000).
	 */
	HOSTIF_ATOMIC uint32_t want_seq;
	HOSTIF_ATOMIC uint32_t want_speed;
	HOSTIF_ATOMIC uint32_t want_duplex;
	uint32_t pad[7];
	HOSTIF_ATOMIC uint64_t drop_to_host;   /* frames the driver had no buffer for */
	HOSTIF_ATOMIC uint64_t drop_from_host; /* frames of macOS that found from_host full */
	uint64_t pad2[6];
	struct hostif_ring to_host;   /* written by the process: frames macOS receives */
	struct hostif_ring from_host; /* written by the driver: frames macOS sends */
};

#define HOSTIF_SHARED_HEADER 16384
#define HOSTIF_SHARED_BYTES (HOSTIF_SHARED_HEADER + 2ULL * HOSTIF_SLOTS * HOSTIF_SLOT_SIZE)

static inline struct hostif_slot *
hostif_slot(struct hostif_shared *sh, int from_host, uint32_t index)
{
	return (struct hostif_slot *)((uint8_t *)sh + HOSTIF_SHARED_HEADER +
		((uint64_t)(from_host ? HOSTIF_SLOTS : 0) + (index & (HOSTIF_SLOTS - 1))) *
		HOSTIF_SLOT_SIZE);
}

#endif
