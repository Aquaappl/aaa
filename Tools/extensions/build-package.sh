#!/bin/zsh
# Builds the replaceable host-side package repair policy.
set -euo pipefail
OUT="${1:?usage: build-package.sh <output-directory>}"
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
    -o "$OUT/KAGURAPackage.dylib" \
    "$ROOT/Tools/extensions/KAGURAPackage.m" \
    -framework UIKit -framework Foundation
