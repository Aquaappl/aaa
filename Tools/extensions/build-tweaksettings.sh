#!/bin/zsh
# Builds the replaceable TweakSettings staging policy.
set -euo pipefail
OUT="${1:?usage: build-tweaksettings.sh <output-directory>}"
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
    -I"$ROOT/Sources/Tweaks" \
    -I"$ROOT/Sources/Environment" \
    -I"$ROOT/Sources/Signing" \
    -I"$ROOT/Sources/LC" \
    -o "$OUT/KAGURATweakSettings.dylib" \
    "$ROOT/Tools/extensions/KAGURATweakSettings.m" \
    -framework UIKit -framework Foundation -framework CoreGraphics
