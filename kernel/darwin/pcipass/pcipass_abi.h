/* SPDX-License-Identifier: BSD-3-Clause */
/* What a process says to the PCIPass driver. Shared by the driver and its clients. */
#ifndef PCIPASS_ABI_H
#define PCIPASS_ABI_H

#include <stdint.h>

#define PCIPASS_SERVICE "PCIPass"

enum {
	PCIPASS_INFO = 0,      /* out[0] vendor|device<<16, out[1] bus<<16|dev<<8|fn, out[2] abi version */
	PCIPASS_BAR_INFO,      /* in: bar. out: memory index, size, type */
	PCIPASS_CFG_READ,      /* in: offset, width (1, 2, 4). out: value */
	PCIPASS_CFG_WRITE,     /* in: offset, width, value */
	PCIPASS_MMIO_READ32,   /* in: memory index, offset. out: value */
	PCIPASS_MMIO_WRITE32,  /* in: memory index, offset, value */
	PCIPASS_DMA_ALLOC,     /* in: bytes. out: slot, segments; struct out: pcipass_seg[] */
	PCIPASS_DMA_FREE,      /* in: slot */
	PCIPASS_DMA_MAP_CALLER,/* struct in: the caller's memory (over 4096 bytes). out as DMA_ALLOC */
	PCIPASS_INTR_ENABLE,   /* asynchronous: completes each time the device interrupts, with a count */
	PCIPASS_INTR_DISABLE,
	PCIPASS_RESET,         /* in: 0 function, 1 hot, 2 warm. out: the system's answer */
	PCIPASS_RESET_STATUS,  /* out: answers to the function and hot resets done when the process came */
	PCIPASS_REVOKE,        /* every connection ends, the caller's too, as when the system sleeps */
};

/*
 * The type given to IOServiceOpen(). One process is the owner. While it is,
 * any number of secondary processes can map the registers and use the calls
 * that read (INFO, BAR_INFO, CFG_READ, MMIO_READ32, RESET_STATUS): memory
 * for the device, interrupts, resets and configuration writes stay the
 * owner's. An extension older than this takes every open for an owner's.
 *
 * Reading or writing a register of a device without power stops the whole
 * system, and the extension cannot take the registers out of a process that
 * has mapped them: a process must itself stop using them before the system
 * sleeps (IORegisterForSystemPower() tells it in time) and put other memory
 * at their addresses if a thread of its may still go there. Before the power
 * goes the extension ends every connection, waiting a few seconds for each
 * process to close its own, and refuses all calls until the wake. Nothing
 * is given back then: the process opens the device again.
 */
#define PCIPASS_OPEN_OWNER 0
#define PCIPASS_OPEN_SECONDARY 1

/* Memory types for IOConnectMapMemory64(). */
#define PCIPASS_MEM_BAR(memory_index) (memory_index)
#define PCIPASS_MEM_DMA(slot) (0x10000 + (slot))

#define PCIPASS_DMA_SLOTS 2048
#define PCIPASS_MAX_SEGS 32
#define PCIPASS_ABI_VERSION 2

struct pcipass_seg {
	uint64_t address; /* as the device must be told it */
	uint64_t length;
};

#endif
