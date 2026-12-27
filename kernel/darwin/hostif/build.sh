#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Michael David
# Needs the DriverKit SDK of Xcode; not part of the meson build.
# Builds DPDKHost.app (installer) holding the HostIf dext, dpdk-hostd and dpdk-hostif. Ad-hoc signed.
# Set DRIVERKIT_BUILD to a local directory if the checkout is in a synced folder.
# HOSTIF_DEV=1 adds a call that ends the driver's process, for loading a new version without a password.
set -e
cd "$(dirname "$0")"
SDK=$(xcrun --sdk driverkit --show-sdk-path)
APPID=org.dpdkhost.app; ID=$APPID.hostif
B=${DRIVERKIT_BUILD:-build}
G=$B/gen; APP=$B/DPDKHost.app; DEXT=$APP/Contents/Library/SystemExtensions/$ID.dext
CXX=(xcrun --sdk driverkit clang++ -target arm64-apple-driverkit24.0 -isysroot "$SDK"
	-std=gnu++20 -fno-exceptions -fno-rtti -O2 -Wall -Wno-deprecated-declarations
	${HOSTIF_DEV:+-DHOSTIF_DEV} -I"$G" -Idext -I.)
# A file provider may add Finder metadata as soon as a bundle is created.
sign() {
	codesign -f -s - --strip-disallowed-xattrs "$@"
}
rm -rf -- "$APP"
mkdir -p "$G" "$DEXT" "$APP/Contents/MacOS"
OBJS=("$B/HostIf.o")
for src in dext/*.iig; do
	c=$(basename "$src" .iig)
	xcrun --sdk driverkit iig --def "$src" --header "$G/$c.h" --impl "$G/$c.iig.cpp" -- \
		-isysroot "$SDK" -x c++ -std=gnu++20 -D__IIG=1 \
		-iframework "$SDK/System/DriverKit/System/Library/Frameworks"
	"${CXX[@]}" -c "$G/$c.iig.cpp" -o "$B/$c.iig.o"
	OBJS+=("$B/$c.iig.o")
done
"${CXX[@]}" -c dext/HostIf.cpp -o "$B/HostIf.o"
"${CXX[@]}" "${OBJS[@]}" -framework DriverKit -framework NetworkingDriverKit -o "$DEXT/$ID"
cp -X dext/Info.plist "$DEXT/Info.plist"
plutil -lint -s "$DEXT/Info.plist"
sign --entitlements dext/dext.entitlements --generate-entitlement-der "$DEXT"
clang -fobjc-arc -O2 -Wall -I../../../drivers/bus/pci/darwin -I../../../lib/pci -I../pcipass app/main.m \
	-framework Cocoa -framework SystemExtensions -framework IOKit \
	-o "$APP/Contents/MacOS/DPDKHost"
mkdir -p "$APP/Contents/Resources"
cp -X org.dpdkhost.hostd.plist "$APP/Contents/Resources/"
# The settings: a pane of System Settings, kept in the app and linked into ~/Library/PreferencePanes by install.
PANE=$APP/Contents/Resources/DPDKHost.prefPane
mkdir -p "$PANE/Contents/MacOS" "$PANE/Contents/Resources"
clang -fobjc-arc -O2 -Wall -bundle -I../../../drivers/bus/pci/darwin -I../../../lib/pci -I../pcipass app/pane.m \
	-framework Cocoa -framework PreferencePanes -framework IOKit \
	-o "$PANE/Contents/MacOS/DPDKHost"
cp -X app/pane-Info.plist "$PANE/Contents/Info.plist"
xcrun ibtool --compile "$PANE/Contents/Resources/DPDKHostPane.nib" app/DPDKHostPane.xib
sign "$PANE"
cp -X app/Info.plist "$APP/Contents/Info.plist"
# The supervisor and its worker, if DPDK has been built (DPDK_BUILD, default the tree's "build").
DPDK_BUILD=${DPDK_BUILD:-../../../build}
for p in dpdk-hostd dpdk-hostif; do
	if [ -x "$DPDK_BUILD/app/$p" ]; then
		cp -X "$DPDK_BUILD/app/$p" "$APP/Contents/MacOS/"
	else
		echo "note: no $p in $DPDK_BUILD/app, the app goes without"
	fi
done
sign --entitlements app/app.entitlements --generate-entitlement-der "$APP"
codesign --verify --strict "$DEXT" "$PANE"
codesign --verify --deep --strict "$APP"
echo "built $APP"
