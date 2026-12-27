/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Which card is this: for programs that keep something about a card. Its
 * address will not do, as the bus number in it changes with the port the
 * dock is in and from one start of the Mac to the next. The serial number
 * in the card's configuration stays (with a network card, made from its
 * Ethernet address).
 */
#ifndef PCIPASS_SERIAL_H
#define PCIPASS_SERIAL_H

#include <stdbool.h>
#include <stdint.h>

#include <IOKit/IOKitLib.h>

#include "pcipass_abi.h"

static inline bool
pcipass_serial_read(io_connect_t conn, uint32_t offset, uint32_t *value)
{
	uint64_t in[2] = { offset, 4 }, out = 0;
	uint32_t n = 1;

	if (IOConnectCallScalarMethod(conn, PCIPASS_CFG_READ, in, 2, &out, &n) != KERN_SUCCESS ||
			n != 1)
		return false;
	*value = (uint32_t)out;
	return true;
}

/*
 * The serial number of the card under an extension's service, if it has
 * one. Read as a secondary process where a process has the card, which
 * disturbs nothing; as the owner where none has, which resets the card as
 * every start of a driver does.
 */
static inline bool
pcipass_serial(io_service_t service, uint64_t *serial)
{
	io_connect_t conn = IO_OBJECT_NULL;
	uint32_t offset = 0x100, header, low, high;
	unsigned int turns;
	bool found = false;

	if (IOServiceOpen(service, mach_task_self(), PCIPASS_OPEN_SECONDARY, &conn) != KERN_SUCCESS &&
			IOServiceOpen(service, mach_task_self(), PCIPASS_OPEN_OWNER, &conn) != KERN_SUCCESS)
		return false;
	/* The extended capabilities: a list in the configuration, from 0x100 on. */
	for (turns = 0; turns < 64 && offset >= 0x100 && offset <= 0xff4; turns++) {
		if (!pcipass_serial_read(conn, offset, &header) || header == 0 || header == 0xffffffff)
			break;
		if ((header & 0xffff) == 0x0003) {
			found = pcipass_serial_read(conn, offset + 4, &low) &&
				pcipass_serial_read(conn, offset + 8, &high);
			if (found)
				*serial = (uint64_t)high << 32 | low;
			break;
		}
		offset = header >> 20;
	}
	IOServiceClose(conn);
	return found && *serial != 0 && *serial != UINT64_MAX;
}

#endif /* PCIPASS_SERIAL_H */
