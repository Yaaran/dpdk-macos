/* SPDX-License-Identifier: BSD-3-Clause */
/* What there is and who has it: for the command line tool and for the pane in System Settings. */
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

#include "pci_registry.h"
#include "pcipass_serial.h"

#define SETTINGS @"/Library/Preferences/org.dpdkhost.plist"
#define DAEMON_LABEL @"org.dpdkhost.hostd"
#define DAEMON_PLIST @"/Library/LaunchDaemons/org.dpdkhost.hostd.plist"
#define STATUS_ROOT @"/var/run/dpdk-host/status.json"
#define PCIPASS_APP @"/Applications/PCIPass.app/Contents/MacOS/PCIPass"
#define HOST_TOOL @"/Applications/DPDKHost.app/Contents/MacOS/DPDKHost"

/* ---- what there is ---- */

/* The network cards on the PCI bus, each with who has it. */
static inline NSArray<NSDictionary *> *
cards_in_registry(void)
{
	NSMutableArray *found = [NSMutableArray array];
	io_iterator_t it = IO_OBJECT_NULL, children;
	io_registry_entry_t entry, child;

	if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOPCIDevice"), &it) !=
			KERN_SUCCESS)
		return found;
	while ((entry = IOIteratorNext(it)) != IO_OBJECT_NULL) {
		CFTypeRef cls = IORegistryEntryCreateCFProperty(entry, CFSTR("class-code"), NULL, 0);
		const uint8_t *bytes = cls != NULL && CFGetTypeID(cls) == CFDataGetTypeID() &&
			CFDataGetLength(cls) >= 3 ? CFDataGetBytePtr(cls) : NULL;
		struct rte_pci_addr addr;

		if (bytes != NULL && bytes[2] == 0x02 && registry_address(entry, &addr)) {
			NSString *holder = @"nobody", *interface = @"";

			if (IORegistryEntryGetChildIterator(entry, kIOServicePlane, &children) == KERN_SUCCESS) {
				while ((child = IOIteratorNext(children)) != IO_OBJECT_NULL) {
					io_name_t name;
					CFTypeRef bsd;

					if (IORegistryEntryGetName(child, name) == KERN_SUCCESS)
						holder = strcmp(name, "PCIPass") == 0 ? @"DPDK" : @(name);
					bsd = IORegistryEntrySearchCFProperty(child, kIOServicePlane,
						CFSTR("BSD Name"), NULL, kIORegistryIterateRecursively);
					if (bsd != NULL) {
						interface = [(__bridge NSString *)bsd copy];
						CFRelease(bsd);
					}
					IOObjectRelease(child);
				}
				IOObjectRelease(children);
			}
			[found addObject:@{
				@"name": [NSString stringWithFormat:@"%04x:%02x:%02x.%x", addr.domain,
					addr.bus, addr.devid, addr.function],
				@"holder": holder, @"interface": interface }];
		}
		if (cls != NULL)
			CFRelease(cls);
		IOObjectRelease(entry);
	}
	IOObjectRelease(it);
	return found;
}

/* What the supervisor last wrote: root's, or the one of a test run by this user. */
static inline NSDictionary *
supervisor_status(void)
{
	NSString *mine = [NSTemporaryDirectory() stringByAppendingPathComponent:@"dpdk-host/status.json"];
	NSData *data = [NSData dataWithContentsOfFile:STATUS_ROOT] ?: [NSData dataWithContentsOfFile:mine];
	id json = data != nil ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;

	return [json isKindOfClass:[NSDictionary class]] ? json : nil;
}

static inline BOOL
extension_running(const char *name)
{
	io_service_t s = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceNameMatching(name));

	if (s == IO_OBJECT_NULL)
		return NO;
	IOObjectRelease(s);
	return YES;
}

/* The modes of a card, as the settings and the supervisor name them, and as people read them. */
static NSString * const mode_words[] = { @"share", @"macos", @"passthrough", @"disabled" };
static NSString * const mode_titles[] = { @"Share with macOS", @"Exclusive macOS", @"Pass through", @"Disabled" };
#define NB_MODES 4

static inline NSInteger
mode_index(NSString *word)
{
	for (NSInteger i = 0; i < NB_MODES; i++)
		if ([mode_words[i] isEqual:word])
			return i;
	return 0;
}

/*
 * What the settings of a card go by: its serial number, as the supervisor
 * read it or as read here, since its address changes with where and when it
 * is plugged in. A card without a number goes by its address.
 */
static inline NSString *
card_key(NSString *name, NSDictionary *status)
{
	io_iterator_t all = IO_OBJECT_NULL;
	io_service_t service;
	NSString *key = nil;

	for (NSDictionary *c in status[@"cards"])
		if ([c[@"name"] isEqual:name] && [c[@"id"] isKindOfClass:[NSString class]])
			return c[@"id"];
	if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceNameMatching("PCIPass"),
			&all) != KERN_SUCCESS)
		return name;
	while ((service = IOIteratorNext(all)) != IO_OBJECT_NULL) {
		io_registry_entry_t parent = IO_OBJECT_NULL;
		struct rte_pci_addr addr;
		uint64_t serial;

		if (key == nil && IORegistryEntryGetParentEntry(service, kIOServicePlane, &parent) ==
				KERN_SUCCESS) {
			if (registry_address(parent, &addr) && [name isEqual:[NSString
					stringWithFormat:@"%04x:%02x:%02x.%x", addr.domain, addr.bus,
					addr.devid, addr.function]] && pcipass_serial(service, &serial))
				key = [NSString stringWithFormat:@"sn-%016llx", serial];
			IOObjectRelease(parent);
		}
		IOObjectRelease(service);
	}
	IOObjectRelease(all);
	return key ?: name;
}

/*
 * The cards that are DPDK's: those the PCIPass extension holds. Other cards
 * of the Mac are not listed.
 */
static inline NSArray<NSDictionary *> *
cards_state(void)
{
	NSDictionary *status = supervisor_status();
	NSDictionary *settings = [NSDictionary dictionaryWithContentsOfFile:SETTINGS];
	NSDictionary *cards = settings[@"Cards"];
	NSMutableArray *out = [NSMutableArray array];

	if (![cards isKindOfClass:[NSDictionary class]])
		cards = nil;
	for (NSDictionary *card in cards_in_registry()) {
		NSString *name = card[@"name"], *detail = @"";
		NSDictionary *conf, *worker = nil;
		NSArray *macs = @[];
		NSString *mode;

		if (![card[@"holder"] isEqual:@"DPDK"])
			continue;
		for (NSDictionary *c in status[@"cards"])
			if ([c[@"name"] isEqual:name])
				worker = c;
		/* Without the supervisor's word on which card this is, its address must do. */
		conf = [worker[@"id"] isKindOfClass:[NSString class]] ? cards[worker[@"id"]] : nil;
		if (![conf isKindOfClass:[NSDictionary class]])
			conf = cards[name];
		if (![conf isKindOfClass:[NSDictionary class]])
			conf = nil;
		mode = mode_words[mode_index(conf[@"Mode"])];
		if (worker == nil)
			detail = @"the supervisor is not running";
		else if (![worker[@"mode"] isEqual:mode])
			detail = @"changing";
		else
			detail = worker[@"state"];
		if ([worker[@"state"] isEqual:@"running"] &&
				[worker[@"mode"] isEqual:@"share"])
			macs = worker[@"app_macs"] ?: @[];
		NSDictionary *row = @{
			@"name" : name,
			@"mode" : mode,
			@"detail" : detail,
			@"dpdk" : @YES,
			@"app_macs" : macs
		};
		[out addObject:row];
	}
	return out;
}

