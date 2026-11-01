#!/bin/bash
# Host-only tests; no device, signing identity or third-party tweak required.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BUILD=$(mktemp -d "${TMPDIR:-/tmp}/kagura-tweak-tests.XXXXXX")
trap 'rm -f "$BUILD/installed-tweaks" "$BUILD/policy" "$BUILD/hooks" "$BUILD/paths" "$BUILD/support" "$BUILD/support-runtime" "$BUILD/native-input" "$BUILD/tweak-settings" "$BUILD/in-place-signing" "$BUILD/extensions" "$BUILD/FixtureSupport/provider.dylib" "$BUILD/OtherSupport/provider.dylib"; rmdir "$BUILD/OtherSupport" "$BUILD/FixtureSupport" "$BUILD"' EXIT

xcrun clang -fobjc-arc -fblocks -framework Foundation -I "$ROOT/Sources" \
  "$ROOT/Sources/KGTweakPolicy.m" "$ROOT/Tools/tests/tweak-policy.m" \
  -o "$BUILD/policy"
"$BUILD/policy"

xcrun clang -fobjc-arc -fblocks -framework Foundation -I "$ROOT/Sources" \
  "$ROOT/Sources/KGObjCHook.m" "$ROOT/Tools/tests/objc-hook.m" \
  -o "$BUILD/hooks"
"$BUILD/hooks"

xcrun clang -fobjc-arc -fblocks -framework Foundation -I "$ROOT/Sources" \
  "$ROOT/Sources/KGHostPaths.m" "$ROOT/Tools/tests/host-paths.m" \
  -o "$BUILD/paths"
"$BUILD/paths"

xcrun clang -fobjc-arc -fblocks -framework Foundation -I "$ROOT/Sources" \
  "$ROOT/Sources/KGSupportLibrary.m" "$ROOT/Tools/tests/support-library.m" \
  -o "$BUILD/support"
"$BUILD/support"

mkdir "$BUILD/FixtureSupport"
xcrun clang -fobjc-arc -dynamiclib -framework Foundation \
  "$ROOT/Tools/tests/support-runtime-fixture.m" -o "$BUILD/FixtureSupport/provider.dylib"
xcrun clang -fobjc-arc -fblocks -framework Foundation -I "$ROOT/Sources" \
  "$ROOT/Sources/KGSupportLibrary.m" "$ROOT/LiveProcess/KGGuestSupportLoader.m" \
  "$ROOT/Tools/tests/support-runtime.m" -o "$BUILD/support-runtime"
"$BUILD/support-runtime" "$BUILD"
mkdir "$BUILD/OtherSupport"
cp "$BUILD/FixtureSupport/provider.dylib" "$BUILD/OtherSupport/provider.dylib"
"$BUILD/support-runtime" "$BUILD" ambiguous

xcrun clang -fobjc-arc -fblocks -framework Foundation -I "$ROOT/Sources" \
  "$ROOT/Sources/KGObjCHook.m" "$ROOT/Sources/KGNativeIconInput.m" \
  "$ROOT/Tools/tests/native-icon-input.m" -o "$BUILD/native-input"
"$BUILD/native-input"

xcrun clang -fobjc-arc -fblocks -framework Foundation -I "$ROOT/Sources" \
  -Wl,-rpath,/var/jb/usr/lib \
  "$ROOT/Sources/KGInstalledTweaks.m" "$ROOT/Tools/tests/installed-tweaks.m" -o "$BUILD/installed-tweaks"
"$BUILD/installed-tweaks"

# dpkg-driven settings-guest staging metadata (KGIPAInstaller stubbed out).
xcrun clang -fobjc-arc -fblocks -framework Foundation -I "$ROOT/Sources" \
  "$ROOT/Sources/KGInstalledTweaks.m" "$ROOT/Sources/KGTweakSettings.m" \
  "$ROOT/Tools/tests/tweak-settings.m" -o "$BUILD/tweak-settings"
"$BUILD/tweak-settings"

# In-place signing of dpkg-owned package files.
xcrun clang -fobjc-arc -fblocks -framework Foundation -I "$ROOT/Sources" \
  "$ROOT/Sources/KGInstalledTweaks.m" "$ROOT/Tools/tests/in-place-signing.m" \
  -o "$BUILD/in-place-signing"

xcrun clang -fobjc-arc -fblocks -framework Foundation -I "$ROOT/Sources" \
  "$ROOT/Sources/KGExtension.m" "$ROOT/Tools/tests/extensions.m" \
  -o "$BUILD/extensions"
"$BUILD/extensions"
"$BUILD/in-place-signing"

# URL bridge contract between the host router and the guest hook. Static checks
# only; device behaviour is verified separately.
python3 "$ROOT/Tools/tests/test-url-router.py" > /dev/null
echo "PASS: url router contract (18 assertions)"
bash "$ROOT/Tools/tests/test-packaging.sh"
