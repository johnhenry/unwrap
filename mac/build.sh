#!/bin/sh
# Builds mac/Unwrap.app.
#   UNWRAP_SIGN="certificate name"   sign with it (default: signed for this Mac only)
#   UNWRAP_UNIVERSAL=1               run on Apple silicon and Intel
#   UNWRAP_NOTARY=profile            also have Apple check it; needs a "Developer ID Application" certificate
#                                    and a profile saved with: xcrun notarytool store-credentials
set -eu
cd "$(dirname "$0")"
if [ -n "${UNWRAP_NOTARY:-}" ]; then case "${UNWRAP_SIGN:-}" in "Developer ID Application"*) ;; *) echo 'Set UNWRAP_SIGN to a "Developer ID Application" certificate to notarise.' >&2; exit 1;; esac; fi
(cd .. && node build.mjs && node src/icons.mjs)
app=Unwrap.app/Contents
rm -rf Unwrap.app && mkdir -p "$app/MacOS" "$app/Resources"
archs=$(uname -m); [ -z "${UNWRAP_UNIVERSAL:-}" ] || archs="arm64 x86_64"
set --
for a in $archs; do
  swiftc -O -swift-version 5 -target "$a-apple-macos14.0" -o "$app/MacOS/Unwrap.$a" Unwrap.swift -parse-as-library
  set -- "$@" "$app/MacOS/Unwrap.$a"
done
lipo -create -output "$app/MacOS/Unwrap" "$@" && rm "$@"
cp Info.plist "$app/" && cp Resources/unwrap.html "$app/Resources/"
iconutil -c icns -o "$app/Resources/Unwrap.icns" Unwrap.iconset
stamp=--timestamp=none; case "${UNWRAP_SIGN:-}" in "Developer ID"*) stamp=--timestamp;; esac
codesign --force --options runtime "$stamp" --sign "${UNWRAP_SIGN:--}" Unwrap.app
codesign --verify --strict Unwrap.app
if [ -n "${UNWRAP_NOTARY:-}" ]; then
  ditto -c -k --keepParent Unwrap.app Unwrap.zip
  xcrun notarytool submit Unwrap.zip --keychain-profile "$UNWRAP_NOTARY" --wait
  rm Unwrap.zip
  xcrun stapler staple Unwrap.app
  spctl --assess --type execute Unwrap.app
fi
echo "Built mac/Unwrap.app"
