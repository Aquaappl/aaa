#!/bin/zsh
# Build KAGURA's host-side shim for the BadAppleSB tweak. The tweak itself is
# installed as a normal package; this shim only attaches the tweak's trigger
# gesture to the home view KAGURA builds (the tweak hooks the system home
# controller, which KAGURA never instantiates).
#
# Output: Resources/Extensions/compat-badapple/KGBadAppleHostShim.dylib (gitignored).
set -e
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
OUT="${1:-$ROOT/Resources/Extensions/compat-badapple/KGBadAppleHostShim.dylib}"
mkdir -p "$(dirname "$OUT")"
xcrun clang -dynamiclib -target arm64-apple-ios15.0 -arch arm64 -arch arm64e \
    -isysroot "$SDK" -fobjc-arc -fblocks \
    -framework Foundation -framework UIKit \
    -I "$ROOT/Sources/Home" -I "$ROOT/Sources/Tweaks" \
    -install_name @rpath/KGBadAppleHostShim.dylib \
    -Wl,-undefined,dynamic_lookup \
    -o "$OUT" "$ROOT/Tools/compat/BadAppleSB/KGBadAppleHostShim.m"
echo "built $OUT"
