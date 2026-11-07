#!/bin/zsh
# Builds the replaceable host-side IPA preparation policy.
set -euo pipefail
OUT="${1:?usage: build-ipa.sh <output-directory>}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$OUT"
xcrun --sdk iphoneos clang \
    -arch arm64 \
    -miphoneos-version-min=17.0 \
    -dynamiclib \
    -fobjc-arc \
    -O2 \
    -undefined dynamic_lookup \
    -I"$ROOT/Sources" \
    -I"$ROOT/Sources/Environment" \
    -I"$ROOT/Sources/Signing" \
    -I"$ROOT/Sources/Runtime" \
    -I"$ROOT/Sources/LC" \
    -I"$ROOT/Sources/Guest" \
    -o "$OUT/KAGURAIPA.dylib" \
    "$ROOT/Tools/extensions/KAGURAIPA.m" \
    -framework UIKit -framework Foundation -framework CoreGraphics -lz
