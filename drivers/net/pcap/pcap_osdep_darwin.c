/* SPDX-License-Identifier: BSD-3-Clause */

#include <net/if.h>
#include <net/if_media.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOBSD.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/network/IONetworkController.h>

#include "pcap_osdep.h"

int
osdep_iface_index_get(const char *name)
{
	return if_nametoindex(name);
}

int
osdep_iface_mac_get(const char *if_name, struct rte_ether_addr *mac)
{
	CFMutableDictionaryRef matching;
	io_service_t service;
	CFTypeRef value;
	int ret = -1;

	/*
	 * The routing socket and getifaddrs can report 02:00:00:00:00:00
	 * for every interface. For phy_mac, read the controller address.
	 */
	matching = IOBSDNameMatching(kIOMainPortDefault, 0, if_name);
	if (matching == NULL)
		return -1;
	service = IOServiceGetMatchingService(kIOMainPortDefault, matching);
	if (service == IO_OBJECT_NULL)
		return -1;
	value = IORegistryEntrySearchCFProperty(service, kIOServicePlane, CFSTR(kIOMACAddress),
			kCFAllocatorDefault, kIORegistryIterateRecursively | kIORegistryIterateParents);
	IOObjectRelease(service);
	if (value == NULL)
		return -1;
	if (CFGetTypeID(value) == CFDataGetTypeID() &&
			CFDataGetLength(value) == RTE_ETHER_ADDR_LEN) {
		memcpy(mac->addr_bytes, CFDataGetBytePtr(value), RTE_ETHER_ADDR_LEN);
		if (rte_is_valid_assigned_ether_addr(mac))
			ret = 0;
	}
	CFRelease(value);
	return ret;
}

int
osdep_iface_link_status(const char *if_name)
{
	struct ifmediareq media = {0};
	int fd, ret;

	if (strlcpy(media.ifm_name, if_name, sizeof(media.ifm_name)) >= sizeof(media.ifm_name))
		return -1;
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return -1;
	ret = ioctl(fd, SIOCGIFMEDIA, &media);
	close(fd);
	if (ret != 0 || (media.ifm_status & IFM_AVALID) == 0)
		return -1;
	return (media.ifm_status & IFM_ACTIVE) != 0;
}
