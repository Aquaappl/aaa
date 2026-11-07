#!/bin/zsh
# Builds the replaceable kagura:// action policy.
set -euo pipefail
OUT="${1:?usage: build-url.sh <output-directory>}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$OUT"
xcrun --sdk iphoneos clang \
    -arch arm64 \
    -miphoneos-version-min=17.0 \
    -dynamiclib \
    -fobjc-arc \
    -O2 \
    -undefined dynamic_lookup \
    -o "$OUT/KAGURAURL.dylib" \
    "$ROOT/Tools/extensions/KAGURAURL.m" \
    -framework UIKit -framework Foundation
