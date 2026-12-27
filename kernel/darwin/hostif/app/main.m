/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * DPDK Host: the settings of what lets macOS share the network cards that
 * DPDK has. The settings are a pane of System Settings (DPDKHost.prefPane,
 * which this program opens when started with no arguments); with arguments
 * it does one thing and ends, for scripts and for the pane.
 *
 *   DPDKHost status                      the cards and who has each
 *   DPDKHost activate | deactivate       install or remove the HostIf driver extension
 *   DPDKHost daemon install | remove     the supervisor (dpdk-hostd) as a launch daemon   [root]
 *   DPDKHost mode <card> share | macos | passthrough | disabled                           [root]
 *                                        share: macOS and other DPDK processes; macos: macOS
 *                                        alone; passthrough: DPDK alone; disabled: nobody
 *   DPDKHost app-mac <card> add | remove <address>
 *                                        a queue of the card for a secondary process      [root]
 *   DPDKHost pcipass on | off            install or remove the PCIPass extension, if its app is there
 *
 * What root must do, the pane asks the administrator's password for.
 */
#import <Cocoa/Cocoa.h>
#import <SystemExtensions/SystemExtensions.h>
#include "state.h"

#define DEXT_ID @"org.dpdkhost.app.hostif"

/* ---- the driver extension ---- */

@interface ExtensionDelegate : NSObject <OSSystemExtensionRequestDelegate>
@end

@implementation ExtensionDelegate
- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request
	actionForReplacingExtension:(OSSystemExtensionProperties *)existing
	withExtension:(OSSystemExtensionProperties *)ext
{
	printf("replacing version %s with %s\n", existing.bundleVersion.UTF8String,
		ext.bundleVersion.UTF8String);
	return OSSystemExtensionReplacementActionReplace;
}
- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request
{
	printf("waiting for approval in System Settings > General > Login Items & Extensions > Driver Extensions\n");
	fflush(stdout);
}
- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result
{
	printf("done, result %ld%s\n", (long)result,
		result == OSSystemExtensionRequestWillCompleteAfterReboot ? " (after a restart)" : "");
	exit(0);
}
- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error
{
	printf("failed: %s (%s %ld)\n", error.localizedDescription.UTF8String,
		error.domain.UTF8String, (long)error.code);
	exit(1);
}
@end

static int
extension_request(BOOL activate)
{
	static ExtensionDelegate *delegate;
	dispatch_queue_t q = dispatch_get_main_queue();
	OSSystemExtensionRequest *r = activate ?
		[OSSystemExtensionRequest activationRequestForExtension:DEXT_ID queue:q] :
		[OSSystemExtensionRequest deactivationRequestForExtension:DEXT_ID queue:q];

	delegate = [ExtensionDelegate new];
	r.delegate = delegate;
	[[OSSystemExtensionManager sharedManager] submitRequest:r];
	dispatch_main();
}

static int
print_status(void)
{
	printf("HostIf extension: %s\n", extension_running("HostIfControl") ? "running" : "not running");
	printf("PCIPass extension: %s\n", extension_running("PCIPass") ? "holds a card" :
		[[NSFileManager defaultManager] fileExistsAtPath:PCIPASS_APP] ?
		"holds no card" : "not installed");
	printf("supervisor: %s\n", [[NSFileManager defaultManager] fileExistsAtPath:DAEMON_PLIST] ?
		"installed" : "not installed");
	for (NSDictionary *c in cards_state())
		printf("%s  %s  (%s)%s\n", [c[@"name"] UTF8String],
			[mode_titles[mode_index(c[@"mode"])] UTF8String], [c[@"detail"] UTF8String],
			[c[@"app_macs"] count] ? [[NSString stringWithFormat:@"  queues for %@",
				[c[@"app_macs"] componentsJoinedByString:@" "]] UTF8String] : "");
	return 0;
}

/* ---- changing things: as root ---- */

static BOOL
valid_card(NSString *s)
{
	NSString *pattern = @"^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[01][0-9a-fA-F]\\.[0-7]$";

	return s.length == 12 &&
		[s rangeOfString:pattern options:NSRegularExpressionSearch].location == 0;
}

static BOOL
valid_mac(NSString *s)
{
	NSString *pattern = @"^[0-9a-fA-F][02468aAcCeE](:[0-9a-fA-F]{2}){5}$";

	return [s isKindOfClass:[NSString class]] && s.length == 17 &&
		![s isEqual:@"00:00:00:00:00:00"] &&
		[s rangeOfString:pattern options:NSRegularExpressionSearch].location == 0;
}

static BOOL
update_macs(NSMutableDictionary *conf, NSString *address, BOOL add)
{
	NSArray *old = conf[@"AppMACs"] ?: @[];
	NSMutableArray *macs = [NSMutableArray array];
	NSString *mac = address.lowercaseString;

	if (![old isKindOfClass:[NSArray class]])
		return NO;
	for (NSString *entry in old) {
		if (!valid_mac(entry) || [macs containsObject:entry.lowercaseString])
			return NO;
		[macs addObject:entry.lowercaseString];
	}
	/* Position in the list is the queue number. An existing entry stays put. */
	if (!add)
		[macs removeObject:mac];
	else if (![macs containsObject:mac])
		[macs addObject:mac];
	if (macs.count > 15) /* MAX_APPS in dpdk-hostd and dpdk-hostif */
		return NO;
	conf[@"AppMACs"] = macs;
	return YES;
}

static int
run(NSString *tool, NSArray<NSString *> *args)
{
	NSTask *task = [NSTask new];

	task.executableURL = [NSURL fileURLWithPath:tool];
	task.arguments = args;
	if (![task launchAndReturnError:NULL])
		return -1;
	[task waitUntilExit];
	return task.terminationStatus;
}

static int
need_root(void)
{
	if (geteuid() == 0)
		return 0;
	fprintf(stderr, "this changes the system: run it as root\n");
	return 1;
}

static int daemon_change(BOOL install);

static int
settings_change(NSString *card, BOOL start, BOOL (^change)(NSMutableDictionary *conf))
{
	NSMutableDictionary *root, *cards, *conf;
	NSFileManager *fm = [NSFileManager defaultManager];
	NSString *address;

	if (need_root())
		return 1;
	address = card.lowercaseString;
	card = card_key(address, supervisor_status());
	root = [fm fileExistsAtPath:SETTINGS] ?
		[NSMutableDictionary dictionaryWithContentsOfFile:SETTINGS] :
		[NSMutableDictionary dictionary];
	if (root == nil || (root[@"Cards"] != nil &&
			![root[@"Cards"] isKindOfClass:[NSDictionary class]]))
		goto invalid;
	cards = [root[@"Cards"] mutableCopy] ?: [NSMutableDictionary dictionary];
	if (cards[card] != nil && ![cards[card] isKindOfClass:[NSDictionary class]])
		goto invalid;
	/* Settings from before cards went by their numbers move over. */
	if (cards[card] == nil && [cards[address] isKindOfClass:[NSDictionary class]])
		cards[card] = cards[address];
	conf = [cards[card] mutableCopy] ?: [NSMutableDictionary dictionary];
	if (!change(conf))
		goto invalid;
	cards[card] = conf;
	if (![card isEqual:address])
		[cards removeObjectForKey:address];
	root[@"Cards"] = cards;
	if (![root writeToFile:SETTINGS atomically:YES]) {
		fprintf(stderr, "cannot write %s\n", SETTINGS.UTF8String);
		return 1;
	}
	/* A newly installed supervisor must see the requested mode on its first scan. */
	if (start && ![fm fileExistsAtPath:DAEMON_PLIST])
		return daemon_change(YES);
	if (run(@"/bin/launchctl", @[ @"kill", @"SIGHUP", @"system/" DAEMON_LABEL ]) != 0) {
		fprintf(stderr, "settings saved, but could not notify dpdk-hostd\n");
		return 1;
	}
	return 0;

invalid:
	fprintf(stderr, "invalid settings for %s or too many application addresses\n",
		card.UTF8String);
	return 1;
}

static int
daemon_change(BOOL install)
{
	NSString *mine = [[NSBundle mainBundle].bundlePath
		stringByAppendingPathComponent:@"Contents/Resources/org.dpdkhost.hostd.plist"];
	NSFileManager *fm = [NSFileManager defaultManager];

	if (need_root())
		return 1;
	run(@"/bin/launchctl", @[ @"bootout", [@"system/" stringByAppendingString:DAEMON_LABEL] ]);
	[fm removeItemAtPath:DAEMON_PLIST error:NULL];
	if (!install)
		return 0;
	if (![fm copyItemAtPath:mine toPath:DAEMON_PLIST error:NULL]) {
		fprintf(stderr, "cannot copy %s\n", mine.UTF8String);
		return 1;
	}
	[fm setAttributes:@{ NSFileOwnerAccountID: @0, NSFileGroupOwnerAccountID: @0,
		NSFilePosixPermissions: @0644 } ofItemAtPath:DAEMON_PLIST error:NULL];
	return run(@"/bin/launchctl", @[ @"bootstrap", @"system", DAEMON_PLIST ]);
}

static int
command(NSArray<NSString *> *a)
{
	NSString *verb = a[0];

	if ([verb isEqual:@"status"])
		return print_status();
	if (a.count == 1 && [verb isEqual:@"activate"])
		return extension_request(YES);
	if (a.count == 1 && [verb isEqual:@"deactivate"])
		return extension_request(NO);
	if (a.count == 2 && [verb isEqual:@"daemon"] &&
			([a[1] isEqual:@"install"] || [a[1] isEqual:@"remove"]))
		return daemon_change([a[1] isEqual:@"install"]);
	if (a.count == 2 && [verb isEqual:@"pcipass"] && ([a[1] isEqual:@"on"] || [a[1] isEqual:@"off"])) {
		if (![[NSFileManager defaultManager] fileExistsAtPath:PCIPASS_APP]) {
			fprintf(stderr, "PCIPass.app is not in /Applications\n");
			return 1;
		}
		return run(PCIPASS_APP, @[ [a[1] isEqual:@"on"] ? @"activate" : @"deactivate" ]);
	}
	if (a.count == 3 && [verb isEqual:@"mode"] && valid_card(a[1]) &&
			[mode_words[mode_index(a[2])] isEqual:a[2]]) {
		return settings_change(a[1], YES, ^BOOL(NSMutableDictionary *conf) {
			conf[@"Mode"] = a[2];
			return YES;
		});
	}
	if (a.count == 4 && [verb isEqual:@"app-mac"] && valid_card(a[1]) && valid_mac(a[3]) &&
			([a[2] isEqual:@"add"] || [a[2] isEqual:@"remove"]))
		return settings_change(a[1], NO, ^BOOL(NSMutableDictionary *conf) {
			return update_macs(conf, a[3], [a[2] isEqual:@"add"]);
		});
	fprintf(stderr, "usage: DPDKHost status | activate | deactivate | daemon install|remove |\n"
		"       mode <card> share|macos|passthrough|disabled | app-mac <card> add|remove <address> | pcipass on|off\n");
	return 2;
}

int
main(int argc, char **argv)
{
	@autoreleasepool {
		if (argc > 1) {
			NSMutableArray *args = [NSMutableArray array];

			for (int i = 1; i < argc; i++)
				[args addObject:@(argv[i])];
			return command(args);
		}
		/* Opened like an application: its settings are a pane of System Settings. */
		NSString *pane = [[NSBundle mainBundle].bundlePath
			stringByAppendingPathComponent:@"Contents/Resources/DPDKHost.prefPane"];

		[[NSWorkspace sharedWorkspace] openURL:[NSURL fileURLWithPath:pane]];
	}
	return 0;
}
