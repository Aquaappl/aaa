#!/bin/zsh
# Builds the replaceable host-side theme policy into the app bundle.
set -euo pipefail
OUT="${1:?usage: build-theme.sh <output-directory>}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$OUT"
xcrun --sdk iphoneos clang \
    -arch arm64 \
    -miphoneos-version-min=17.0 \
    -dynamiclib \
    -fobjc-arc \
    -O2 \
    -o "$OUT/KAGURATheme.dylib" \
    "$ROOT/Tools/extensions/KAGURATheme.m" \
    -framework UIKit -framework CoreGraphics -framework Foundation
