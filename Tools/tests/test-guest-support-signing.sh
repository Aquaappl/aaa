#!/bin/bash
# Ad-hoc fixture signatures only: no personal signing key or device required.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BUILD=$(mktemp -d "${TMPDIR:-/tmp}/kagura-support-signing.XXXXXX")
APP="$BUILD/Fixture.app"
NESTED="$APP/Nested.app"
cleanup() {
  # Only this invocation's generated fixture tree is removed.
  rm -rf -- "$BUILD"
}
trap cleanup EXIT
mkdir -p "$APP/ExampleSupport/CydiaSubstrate.framework" "$NESTED/ExampleSupport"
xcrun clang -fobjc-arc -dynamiclib -framework Foundation \
  "$ROOT/Tools/tests/support-runtime-fixture.m" -o "$APP/ExampleSupport/provider.dylib"
cp "$APP/ExampleSupport/provider.dylib" "$APP/ExampleSupport/CydiaSubstrate.framework/CydiaSubstrate"
cp "$APP/ExampleSupport/provider.dylib" "$NESTED/ExampleSupport/provider.dylib"
xcrun clang -x c -o "$NESTED/Fixture" - <<'C'
int main(void) { return 0; }
C
cat > "$NESTED/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.example.support-signing</string>
<key>CFBundleExecutable</key><string>Fixture</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
PLIST
codesign --force --sign - "$NESTED"
bash "$ROOT/Tools/sign-guest-support.sh" "$APP" -
codesign --verify --strict "$APP/ExampleSupport/provider.dylib"
codesign --verify --strict "$APP/ExampleSupport/CydiaSubstrate.framework/CydiaSubstrate"
codesign --verify --strict "$NESTED/ExampleSupport/provider.dylib"
codesign --verify --strict "$NESTED"
if bash "$ROOT/Tools/sign-guest-support.sh" "$BUILD" - 2>/dev/null; then
  echo "FAIL: non-app root accepted" >&2
  exit 1
fi
echo "PASS: guest support packaging (dylib, framework executable, nested app seal, root guard)"
