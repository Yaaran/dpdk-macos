/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * The address DPDK gives a PCI device of the I/O Registry. Here, and with
 * nothing of DPDK in it but the address structure, so that a program that
 * only watches the registry names devices as the bus does.
 */
#ifndef PCI_REGISTRY_H
#define PCI_REGISTRY_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

#include <rte_pci.h>

/*
 * Which PCIe controller a device is under, as the PCI domain. Each controller
 * on Apple Silicon numbers its buses from zero, so bus, device and function
 * alone can name several devices. The controllers are apcie<N> (built in)
 * and apciec<N> (one for each Thunderbolt port): the domain is N for the
 * first kind and 0xc0 + N for the second.
 */
static inline uint32_t
registry_domain(io_registry_entry_t device)
{
	io_registry_entry_t at = device, up = IO_OBJECT_NULL;
	uint32_t domain = 0;
	int depth;

	IOObjectRetain(at);
	for (depth = 0; depth < 32; depth++) {
		io_name_t name;

		if (IORegistryEntryGetName(at, name) == KERN_SUCCESS &&
				strncmp(name, "apcie", 5) == 0) {
			const char *digits = name + 5;
			bool thunderbolt = *digits == 'c';

			if (thunderbolt)
				digits++;
			if (*digits >= '0' && *digits <= '9' && strchr(digits, '-') == NULL) {
				domain = (thunderbolt ? 0xc0 : 0) +
					(uint32_t)strtoul(digits, NULL, 10);
				break;
			}
		}
		if (IORegistryEntryGetParentEntry(at, kIOServicePlane, &up) != KERN_SUCCESS)
			break;
		IOObjectRelease(at);
		at = up;
	}
	IOObjectRelease(at);
	return domain;
}

/* The address the system prints for a device: "bus:device:function", decimal. */
static inline bool
registry_address(io_registry_entry_t entry, struct rte_pci_addr *addr)
{
	CFTypeRef value = IORegistryEntryCreateCFProperty(entry, CFSTR("pcidebug"),
			kCFAllocatorDefault, 0);
	char text[64];
	unsigned int bus, devid, function;
	bool found = false;

	if (value == NULL)
		return false;
	if (CFGetTypeID(value) == CFStringGetTypeID() &&
			CFStringGetCString(value, text, sizeof(text), kCFStringEncodingUTF8) &&
			sscanf(text, "%u:%u:%u", &bus, &devid, &function) == 3 &&
			bus <= UINT8_MAX && devid <= 31 && function <= 7) {
		addr->domain = registry_domain(entry);
		addr->bus = (uint8_t)bus;
		addr->devid = (uint8_t)devid;
		addr->function = (uint8_t)function;
		found = true;
	}
	CFRelease(value);
	return found;
}

#endif
