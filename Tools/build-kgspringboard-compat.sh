#!/bin/zsh
# Build the SpringBoard compatibility image embedded at
# Resources/Extensions/substrate/KGSpringBoardCompat.dylib. Tweaks that bind
# classes iOS 27 removed (SBSceneManagerCoordinator) resolve them here because
# the loader links this file in place of SpringBoard.framework.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
OUT="${1:-$ROOT/Resources/Extensions/substrate/KGSpringBoardCompat.dylib}"
xcrun clang -dynamiclib -target arm64-apple-ios15.0 -arch arm64 -arch arm64e \
    -isysroot "$SDK" -fobjc-arc -Wl,-undefined,dynamic_lookup \
    -framework UIKit \
    -install_name @rpath/KGSpringBoardCompat.dylib \
    -framework Foundation \
    -o "$OUT" "$ROOT/Sources/Tweaks/KGSpringBoardCompat.m"
echo "built $OUT"
