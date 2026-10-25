#!/bin/zsh
# Build the vendored TweakSettings app and keep it as an MH_EXECUTE app for the
# catalog; LiveProcess converts the staged copy to MH_DYLIB on launch. The source tree lives in Vendor/TweakSettings; the
# generated payload is committed so a normal KAGURA build does not require the
# TweakSettings project to be present.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DERIVED=${DERIVED_DATA:-$ROOT/build/tweaksettings}
IDENTITY=${CODESIGN_IDENTITY:-${KAGURA_CODE_SIGN_IDENTITY:-}}
APP="$DERIVED/Build/Products/Release-iphoneos/TweakSettings.app"
DST=${1:-$ROOT/Resources/TweakSettingsPayload}

xcodebuild -project "$ROOT/Vendor/TweakSettings/TweakSettings.xcodeproj" \
    -scheme TweakSettings -configuration Release -sdk iphoneos \
    -destination 'generic/platform=iOS' -derivedDataPath "$DERIVED" \
    CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY='' \
    IPHONEOS_DEPLOYMENT_TARGET=17.0 build

test -x "$APP/TweakSettings"
rm -rf "$DST"
mkdir -p "$DST"
ditto "$APP"/. "$DST"/
# SnowBoardBase is required by SnowboardPrefs' standard theme selector.
if [ -d "$ROOT/SettingsApp/PreferenceBundles/SnowBoardSupport" ]; then
    ditto "$ROOT/SettingsApp/PreferenceBundles/SnowBoardSupport" "$DST/SnowBoardSupport"
fi


plutil -remove UIRequiredDeviceCapabilities "$DST/Info.plist" 2>/dev/null || true
plutil -remove UILaunchStoryboardName "$DST/Info.plist" 2>/dev/null || true
plutil -replace UIDesignRequiresCompatibility -bool YES "$DST/Info.plist" 2>/dev/null \
    || plutil -insert UIDesignRequiresCompatibility -bool YES "$DST/Info.plist"
plutil -replace MinimumOSVersion -string 17.0 "$DST/Info.plist" 2>/dev/null \
    || plutil -insert MinimumOSVersion -string 17.0 "$DST/Info.plist"

if [ -n "$IDENTITY" ]; then
    codesign --force --sign "$IDENTITY" "$DST/TweakSettings"
    codesign --force --sign "$IDENTITY" "$DST"
fi
echo "TweakSettings payload: $DST"
