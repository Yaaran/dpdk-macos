#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Michael David
# Needs the DriverKit SDK of Xcode; not part of the meson build.
# Builds PCIPass.app (installer) holding the PCIPass dext, and the test client. Ad-hoc signed.
set -e
cd "$(dirname "$0")"
SDK=$(xcrun --sdk driverkit --show-sdk-path)
APPID=org.pcipass.app; ID=$APPID.driver
B=${DRIVERKIT_BUILD:-build}
G=$B/gen; APP=$B/PCIPass.app; DEXT=$APP/Contents/Library/SystemExtensions/$ID.dext
CXX=(xcrun --sdk driverkit clang++ -target arm64-apple-driverkit24.0 -isysroot "$SDK"
	-std=gnu++20 -fno-exceptions -fno-rtti -O2 -Wall -I"$G" -Idext -I.)
sign() {
	codesign -f -s - --strip-disallowed-xattrs "$@"
}
rm -rf -- "$APP"
mkdir -p "$G" "$DEXT" "$APP/Contents/MacOS"
OBJS=("$B/PCIPass.o")
for c in PCIPass PCIPassUserClient; do
	xcrun --sdk driverkit iig --def dext/$c.iig --header "$G/$c.h" --impl "$G/$c.iig.cpp" -- \
		-isysroot "$SDK" -x c++ -std=gnu++20 -D__IIG=1 \
		-iframework "$SDK/System/DriverKit/System/Library/Frameworks"
	"${CXX[@]}" -c "$G/$c.iig.cpp" -o "$B/$c.iig.o"
	OBJS+=("$B/$c.iig.o")
done
"${CXX[@]}" -c dext/PCIPass.cpp -o "$B/PCIPass.o"
"${CXX[@]}" "${OBJS[@]}" -framework DriverKit -framework PCIDriverKit -o "$DEXT/$ID"
# The devices to take come from devices.conf: "vendor:device" becomes 0x<device><vendor>.
MATCH=$(sed -e 's/#.*//' devices.conf | awk 'NF {
	if ($1 !~ /^[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]$/) {
		print "devices.conf: bad line: " $0 > "/dev/stderr"; exit 1 }
	split($1, id, ":"); printf "%s0x%s%s", sep, tolower(id[2]), tolower(id[1]); sep = " " }')
[ -n "$MATCH" ] || { echo "devices.conf lists no device" >&2; exit 1; }
sed "s/@PCI_MATCH@/$MATCH/" dext/Info.plist.in > "$DEXT/Info.plist"
plutil -lint -s "$DEXT/Info.plist"
echo "takes: $MATCH"
sign --entitlements dext/dext.entitlements --generate-entitlement-der "$DEXT"
clang -fobjc-arc -O2 -Wall app/main.m -framework Foundation -framework SystemExtensions \
	-o "$APP/Contents/MacOS/PCIPass"
cp -X app/Info.plist "$APP/Contents/Info.plist"
sign --entitlements app/app.entitlements --generate-entitlement-der "$APP"
codesign --verify --strict "$DEXT"
codesign --verify --deep --strict "$APP"
clang -O2 -Wall -I. client/pcipass-test.c -framework IOKit -framework CoreFoundation \
	-o "$B/pcipass-test"
echo "built $APP"
