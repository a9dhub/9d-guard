#!/bin/bash
# Builds "9D Guard.app" and a zip. Run on a Mac with Go installed.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist && mkdir -p "dist/9D Guard.app/Contents/MacOS" "dist/9D Guard.app/Contents/Resources" dist/icon.iconset
for a in arm64 amd64; do GOOS=darwin GOARCH=$a CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "dist/9dguard-$a" .; done
lipo -create -output "dist/9D Guard.app/Contents/MacOS/9dguard" dist/9dguard-arm64 dist/9dguard-amd64
for s in 16 32 128 256 512; do
  sips -z $s $s mac/icon.png --out dist/icon.iconset/icon_${s}x${s}.png >/dev/null
  sips -z $((s*2)) $((s*2)) mac/icon.png --out dist/icon.iconset/icon_${s}x${s}@2x.png >/dev/null
done
iconutil -c icns -o "dist/9D Guard.app/Contents/Resources/icon.icns" dist/icon.iconset
cp mac/Info.plist "dist/9D Guard.app/Contents/Info.plist"
codesign --force --sign - "dist/9D Guard.app"
codesign --verify --strict "dist/9D Guard.app"
(cd dist && ditto -c -k --keepParent "9D Guard.app" 9D-Guard-Mac.zip && shasum -a 256 9D-Guard-Mac.zip > 9D-Guard-Mac.zip.sha256)
