#!/bin/sh
# Makes the files to hand out, in dist/. Uploads nothing. See RELEASING.md.
set -eu
cd "$(dirname "$0")"
version=$(node -p 'require("./package.json").version')
for v in "$(node -p 'require("./extension/manifest.json").version')" "$(plutil -extract CFBundleShortVersionString raw mac/Info.plist)"; do
  [ "$v" = "$version" ] || { echo "Versions differ: package.json has $version, another file has $v." >&2; exit 1; }
done
UNWRAP_UNIVERSAL=1 sh mac/build.sh
rm -rf dist && mkdir dist
npm pack --silent --pack-destination dist
(cd extension && zip -qrX "../dist/unwrap-extension-$version.zip" . -x '*.DS_Store')
ditto -c -k --keepParent mac/Unwrap.app "dist/Unwrap-mac-$version.zip"
cp unwrap.html dist/
(cd dist && shasum -a 256 -- * > SHA256SUMS && cat SHA256SUMS)
