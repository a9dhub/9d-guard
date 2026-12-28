#!/bin/bash
# Publishes the tested app. The version comes from mac/Info.plist, so change it
# there before each new release.
set -euo pipefail
cd "$(dirname "$0")/.."
V=$(sed -n 's|.*<key>CFBundleShortVersionString</key><string>\([0-9.]*\)</string>.*|\1|p' mac/Info.plist)
[ -n "$V" ] || { echo "No version found in mac/Info.plist"; exit 1; }
(cd out && sha256sum -c 9D-Guard-Mac.zip.sha256)
if gh release view "v$V" >/dev/null 2>&1; then
  echo "Version $V is already published. Change the version in mac/Info.plist first."
  exit 1
fi
gh release create "v$V" --draft --target "$GITHUB_SHA" --title "9D Guard AI security $V (early test version)" --notes-file RELEASE_NOTES.md out/9D-Guard-Mac.zip out/9D-Guard-Mac.zip.sha256
gh release edit "v$V" --draft=false --latest
