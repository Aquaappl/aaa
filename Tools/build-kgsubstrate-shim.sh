#!/bin/zsh
# Build the thin CydiaSubstrate-compatible shim embedded at
# Resources/Fonts/KGCydiaSubstrate.dylib. It forwards MSHook* calls to the
# host's guarded KGHook* entry points, which in turn use KGEllekit.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
OUT="${1:-$ROOT/Resources/Fonts/KGCydiaSubstrate.dylib}"
xcrun clang -dynamiclib -target arm64-apple-ios15.0 -arch arm64 -arch arm64e \
    -isysroot "$SDK" -Wl,-undefined,dynamic_lookup \
    -o "$OUT" "$ROOT/Sources/KGCydiaSubstrateShim.m"
echo "built $OUT"
