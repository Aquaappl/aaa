#!/bin/zsh
# Build the real Cephei runtime (Apache-2.0, vendored under ThirdParty/Cephei)
# into Resources/Cephei/Cephei. The host bridges this binary to the emulated
# rootless paths that tweaks link against.
#
# HBOutputForShellCommand is skipped: it depends on the Swift tool's generated
# header (Cephei-Swift.h), which is not part of the runtime tweaks need.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
SRC="$ROOT/ThirdParty/Cephei"
OUT="${1:-$ROOT/Resources/CompatLibraries/Cephei/Cephei.dylib}"
mkdir -p "$(dirname "$OUT")"

xcrun clang -fobjc-arc -fmodules -dynamiclib \
    -target arm64-apple-ios15.0 -arch arm64 -arch arm64e \
    -isysroot "$SDK" \
    -I "$SRC/compat" -I "$SRC/main" \
    -install_name /var/jb/Library/Frameworks/Cephei.framework/Cephei \
    -Wl,-undefined,dynamic_lookup \
    -framework Foundation -framework UIKit -framework CoreGraphics \
    -o "$OUT" \
    "$SRC/main/HBPreferences.m" \
    "$SRC/main/HBPreferencesCore.m" \
    "$SRC/main/HBPreferencesCore+Conveniences.m" \
    "$SRC/main/HBRespringController.m"

codesign -f -s - "$OUT"
echo "built $OUT"
