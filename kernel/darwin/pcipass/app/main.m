/* SPDX-License-Identifier: BSD-3-Clause */
/* PCIPass activate | deactivate : asks macOS to install or remove the PCIPass driver. */
#import <Foundation/Foundation.h>
#import <SystemExtensions/SystemExtensions.h>

#define DEXT_ID @"org.pcipass.app.driver"

@interface Delegate : NSObject <OSSystemExtensionRequestDelegate>
@end

@implementation Delegate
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

int
main(int argc, char **argv)
{
	@autoreleasepool {
		Delegate *d = [Delegate new];
		OSSystemExtensionRequest *r;
		dispatch_queue_t q = dispatch_get_main_queue();

		if (argc == 2 && strcmp(argv[1], "activate") == 0)
			r = [OSSystemExtensionRequest activationRequestForExtension:DEXT_ID queue:q];
		else if (argc == 2 && strcmp(argv[1], "deactivate") == 0)
			r = [OSSystemExtensionRequest deactivationRequestForExtension:DEXT_ID queue:q];
		else {
			fprintf(stderr, "usage: PCIPass activate|deactivate\n");
			return 2;
		}
		r.delegate = d;
		[[OSSystemExtensionManager sharedManager] submitRequest:r];
		dispatch_main();
	}
}
