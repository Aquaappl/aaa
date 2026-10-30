#!/bin/zsh
# Build the Cephei-compatible shim embedded at Resources/Fonts/KGCephei.dylib.
# The host bridges it to the emulated rootless paths
# (/var/jb/usr/lib/libCephei.dylib and Cephei*.framework) so tweaks that link
# Cephei resolve HBPreferences / HBRespringController / HBLog*.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
OUT="${1:-$ROOT/Resources/Fonts/KGCephei.dylib}"
xcrun clang -fobjc-arc -dynamiclib -target arm64-apple-ios15.0 -arch arm64 -arch arm64e \
    -isysroot "$SDK" -Wl,-undefined,dynamic_lookup \
    -framework Foundation -framework CoreGraphics \
    -o "$OUT" "$ROOT/Sources/KGCepheiShim.m"
# Match the other embedded shims: an ad-hoc signature is enough for a
# development-signed host (library validation is relaxed by get-task-allow).
codesign -f -s - "$OUT"
echo "built $OUT"
