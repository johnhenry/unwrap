#!/bin/sh
# Builds mac/Unwrap.app. Set UNWRAP_SIGN to a certificate name to sign with it; otherwise it is signed for this Mac only.
set -eu
cd "$(dirname "$0")"
(cd .. && node build.mjs && node src/icons.mjs)
app=Unwrap.app/Contents
rm -rf Unwrap.app && mkdir -p "$app/MacOS" "$app/Resources"
swiftc -O -swift-version 5 -target "$(uname -m)-apple-macos14.0" -o "$app/MacOS/Unwrap" Unwrap.swift -parse-as-library
cp Info.plist "$app/" && cp Resources/unwrap.html "$app/Resources/"
iconutil -c icns -o "$app/Resources/Unwrap.icns" Unwrap.iconset
codesign --force --sign "${UNWRAP_SIGN:--}" Unwrap.app
echo "Built $(pwd)/Unwrap.app"
