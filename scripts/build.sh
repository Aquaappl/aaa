#!/usr/bin/env bash
# Build Escapist into an unsigned .ipa / .tipa.
# Runs on macOS (this repository's Actions workflow, .github/workflows/build.yml, or locally).
# Single source of truth for the build.
set -euo pipefail

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$PWD"

# Logs for the release (the workflow attaches build-logs/* to it, success or failure):
#   build.log       everything this script prints
#   xcodebuild.log  raw xcodebuild output
#   errors.txt      compiler/linker errors with context, or "no errors"
LOGDIR="$ROOT/build-logs"
rm -rf "$LOGDIR"; mkdir -p "$LOGDIR"
exec > >(tee "$LOGDIR/build.log") 2>&1

summarize_errors() {
  local status=$?
  {
    echo "build $(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown): exit $status"
    if [ "$status" -eq 0 ]; then
      echo "no errors"
    elif [ -f "$LOGDIR/xcodebuild.log" ] && grep -qE "(error|fatal error):|\*\* BUILD FAILED" "$LOGDIR/xcodebuild.log"; then
      grep -nE -B2 -A3 "^[^ ].*: (error|fatal error):|^ld: |^clang: error|Undefined symbol|\*\* BUILD FAILED|The following build commands failed" \
        "$LOGDIR/xcodebuild.log" | cut -c1-400 | head -600
    else
      echo "(no compiler errors found; last lines of build.log:)"
      tail -n 60 "$LOGDIR/build.log"
    fi
  } > "$LOGDIR/errors.txt" 2>&1
  return $status
}
trap summarize_errors EXIT

echo "==> Escapist build root: $ROOT"

if ! command -v xcodegen >/dev/null 2>&1; then
  echo "==> installing xcodegen"
  brew install xcodegen
fi

# OpenSSL for ZSign (the same release LiveContainer builds with), downloaded, never committed.
if [ ! -d third_party/OpenSSL.xcframework ]; then
  echo "==> downloading OpenSSL.xcframework"
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/OpenSSL.xcframework.zip" \
    https://github.com/krzyzanowskim/OpenSSL/releases/download/3.6.5000/OpenSSL.xcframework.zip
  ( cd "$tmp" && unzip -q OpenSSL.xcframework.zip )
  mv "$tmp/OpenSSL.xcframework" third_party/OpenSSL.xcframework
  rm -rf "$tmp"
fi
ls third_party/OpenSSL.xcframework

echo "==> generating Xcode project"
xcodegen generate

echo "==> xcodebuild (Release, iphoneos, unsigned)"
set -o pipefail
xcodebuild \
  -project Escapist.xcodeproj \
  -scheme Escapist \
  -configuration Release \
  -sdk iphoneos \
  -derivedDataPath build \
  -skipPackagePluginValidation \
  -skipMacroValidation \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  2>&1 | tee "$LOGDIR/xcodebuild.log" \
  | { command -v xcbeautify >/dev/null 2>&1 && xcbeautify || cat; }

PRODUCTS="build/Build/Products/Release-iphoneos"
APP="$PRODUCTS/Escapist.app"
[ -d "$APP" ] || { echo "!! build product not found: $APP" >&2; exit 1; }
[ -d "$APP/PlugIns/LiveProcess.appex" ] || { echo "!! LiveProcess.appex is not embedded" >&2; exit 1; }

# The bootstrap's roothideinit.dylib replacement, as a resource of the app (never loaded by it).
[ -f "$PRODUCTS/roothideinit.dylib" ] || { echo "!! roothideinit.dylib was not built" >&2; exit 1; }
cp -f "$PRODUCTS/roothideinit.dylib" "$APP/roothideinit.dylib"
rm -f "$APP/Frameworks/roothideinit.dylib"
if otool -L "$APP/Escapist" | grep -q roothideinit; then
  echo "!! the app links roothideinit.dylib" >&2; exit 1
fi

# The guest SpringBoard as a tar: a nested .app would be taken for a second app by SideStore.
[ -d "$PRODUCTS/SpringBoard.app" ] || { echo "!! SpringBoard.app was not built" >&2; exit 1; }
rm -rf "$APP/SpringBoard.app"
# The widget host goes inside it (WidgetHost/EscapistWidgetHost; a plain executable, not an app).
[ -f "$PRODUCTS/EscapistWidgetHost.app/EscapistWidgetHost" ] || { echo "!! the widget host was not built" >&2; exit 1; }
rm -rf "$APP/EscapistWidgetHost.app" "$PRODUCTS/SpringBoard.app/WidgetHost"
mkdir -p "$PRODUCTS/SpringBoard.app/WidgetHost"
cp -f "$PRODUCTS/EscapistWidgetHost.app/EscapistWidgetHost" "$PRODUCTS/SpringBoard.app/WidgetHost/EscapistWidgetHost"
( cd "$PRODUCTS" && tar -cf "$ROOT/$APP/SpringBoard.tar" SpringBoard.app )

# Stamp the commit into Info.plist (shown in the app and at the top of its logs).
BUILD_ID="$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
/usr/libexec/PlistBuddy -c "Add :EKBuildID string ${BUILD_ID}" "$APP/Info.plist" 2>/dev/null \
  || /usr/libexec/PlistBuddy -c "Set :EKBuildID ${BUILD_ID}" "$APP/Info.plist"
echo "    build id: ${BUILD_ID}"

# The version AltStore / SideStore compare (EK_VERSION / EK_BUILD from the workflow: 0.1.<run>).
if [ -n "${EK_VERSION:-}" ]; then
  for plist in "$APP/Info.plist" "$APP/PlugIns/LiveProcess.appex/Info.plist"; do
    /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${EK_VERSION}" "$plist"
    /usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${EK_BUILD:-1}" "$plist"
  done
  echo "    version: ${EK_VERSION} (${EK_BUILD:-1})"
fi

echo "==> packaging .ipa / .tipa"
rm -rf payload Escapist.ipa Escapist.tipa
mkdir -p payload/Payload
cp -R "$APP" payload/Payload/
( cd payload && zip -qry "$ROOT/Escapist.ipa" Payload )
cp "$ROOT/Escapist.ipa" "$ROOT/Escapist.tipa"
rm -rf payload

echo "==> done:"
ls -lh Escapist.ipa Escapist.tipa
