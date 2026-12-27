/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * The pane of DPDK Host in System Settings: the cards that are DPDK's, each
 * with its mode. It changes nothing itself: it runs the DPDKHost tool, as
 * root where needed, with the administrator's password asked for.
 */
#import <Cocoa/Cocoa.h>
#import <PreferencePanes/PreferencePanes.h>

#include "state.h"

@interface DPDKHostPane : NSPreferencePane
@property NSStackView *rows;
@property NSTimer *timer;
@property NSArray<NSString *> *shown;                                   /* the cards the rows are for */
@property NSMutableDictionary<NSString *, NSSegmentedControl *> *modes; /* by card */
@property NSMutableDictionary<NSString *, NSTextField *> *details;
- (void)fill;
@end

@implementation DPDKHostPane

/*
 * The view comes from the interface file, as System Settings expects of a
 * pane; it is never replaced, and what is in it is changed in place.
 */
- (void)mainViewDidLoad
{
	NSView *box = self.mainView;

	self.modes = [NSMutableDictionary dictionary];
	self.details = [NSMutableDictionary dictionary];
	self.rows = [NSStackView new];
	self.rows.orientation = NSUserInterfaceLayoutOrientationVertical;
	self.rows.alignment = NSLayoutAttributeLeading;
	self.rows.spacing = 18;
	self.rows.translatesAutoresizingMaskIntoConstraints = NO;
	[box addSubview:self.rows];
	[NSLayoutConstraint activateConstraints:@[
		[self.rows.topAnchor constraintEqualToAnchor:box.topAnchor constant:16],
		[self.rows.leadingAnchor constraintEqualToAnchor:box.leadingAnchor constant:16],
	]];
	[self fill];
}

- (void)willSelect
{
	[self fill];
}

- (void)didSelect
{
	[self.timer invalidate];
	self.timer = [NSTimer scheduledTimerWithTimeInterval:3 repeats:YES block:^(NSTimer *t) {
		[self fill];
	}];
}

- (void)willUnselect
{
	[self.timer invalidate];
	self.timer = nil;
}

/* Run the tool as root. Its arguments are ours or checked: no quote can be in them. */
- (void)asRoot:(NSArray<NSString *> *)args
{
	NSMutableString *line = [NSMutableString stringWithFormat:@"'%@'", HOST_TOOL];

	for (NSString *arg in args)
		[line appendFormat:@" '%@'", arg];
	NSString *script = [NSString stringWithFormat:
		@"do shell script \"%@\" with prompt \"DPDK Host changes a network setting.\" "
		"with administrator privileges", line];
	NSDictionary *error = nil;

	[[[NSAppleScript alloc] initWithSource:script] executeAndReturnError:&error];
	if (error != nil && [error[NSAppleScriptErrorNumber] intValue] != -128) {
		NSAlert *alert = [NSAlert new];

		alert.messageText = @"The change was not made";
		alert.informativeText = error[NSAppleScriptErrorMessage] ?: @"";
		[alert runModal];
	}
	[self fill];
}

- (void)setMode:(NSSegmentedControl *)control
{
	[self asRoot:@[ @"mode", control.identifier, mode_words[control.selectedSegment] ]];
}

/* The rows are made again only when the cards are other ones; else their values are set. */
- (void)fill
{
	NSArray<NSDictionary *> *cards = cards_state();
	NSArray<NSString *> *names = [cards valueForKey:@"name"];

	if (self.shown == nil || ![names isEqual:self.shown]) {
		for (NSView *v in [self.rows.arrangedSubviews copy])
			[v removeFromSuperview];
		[self.modes removeAllObjects];
		[self.details removeAllObjects];
		if (cards.count == 0) {
			NSTextField *none = [NSTextField labelWithString:@"No network card is with DPDK."];

			none.textColor = [NSColor secondaryLabelColor];
			[self.rows addArrangedSubview:none];
		}
		for (NSDictionary *c in cards) {
			NSTextField *name = [NSTextField labelWithString:c[@"name"]];
			NSTextField *detail = [NSTextField labelWithString:@""];
			NSSegmentedControl *modes = [NSSegmentedControl
				segmentedControlWithLabels:@[ mode_titles[0], mode_titles[1], mode_titles[2], mode_titles[3] ]
				trackingMode:NSSegmentSwitchTrackingSelectOne target:self action:@selector(setMode:)];
			NSStackView *top = [NSStackView stackViewWithViews:@[ name, detail ]];
			NSStackView *row = [NSStackView stackViewWithViews:@[ top, modes ]];

			name.font = [NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightMedium];
			detail.textColor = [NSColor secondaryLabelColor];
			modes.identifier = c[@"name"];
			row.orientation = NSUserInterfaceLayoutOrientationVertical;
			row.alignment = NSLayoutAttributeLeading;
			row.spacing = 6;
			[self.rows addArrangedSubview:row];
			self.modes[c[@"name"]] = modes;
			self.details[c[@"name"]] = detail;
		}
		self.shown = names;
	}
	for (NSDictionary *c in cards) {
		/* Not under a held button: a control being clicked keeps what the click made of it. */
		if ([NSEvent pressedMouseButtons] == 0)
			self.modes[c[@"name"]].selectedSegment = mode_index(c[@"mode"]);
		self.details[c[@"name"]].stringValue = c[@"detail"];
	}
}
@end
