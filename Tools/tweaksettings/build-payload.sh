#!/bin/zsh
# Build the vendored TweakSettings app and keep it as an MH_EXECUTE app for the
# catalog; LiveProcess converts the staged copy to MH_DYLIB on launch. The source tree lives in Vendor/TweakSettings; the
# generated payload is committed so a normal KAGURA build does not require the
# TweakSettings project to be present.
#
# Nothing SnowBoard-specific ships in the payload: preference bundles and their
# runtime libraries are staged from the installed package tree by the host
# (see KGTweakSettingsSyncGuestContent). TSImageGuard is KAGURA's own image
# guard and stays bundled, loaded through libraries.plist.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DERIVED=${DERIVED_DATA:-$ROOT/build/tweaksettings}
IDENTITY=${CODESIGN_IDENTITY:-${KAGURA_CODE_SIGN_IDENTITY:-}}
APP="$DERIVED/Build/Products/Release-iphoneos/TweakSettings.app"
DST=${1:-$ROOT/Resources/TweakSettingsPayload}
GUEST="$ROOT/Resources/TweakSettingsGuestPayload"

xcodebuild -project "$ROOT/Vendor/TweakSettings/TweakSettings.xcodeproj" \
    -scheme TweakSettings -configuration Release -sdk iphoneos \
    -destination 'generic/platform=iOS' -derivedDataPath "$DERIVED" \
    CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY='' \
    IPHONEOS_DEPLOYMENT_TARGET=17.0 build

test -x "$APP/TweakSettings"
rm -rf "$DST"
mkdir -p "$DST"
ditto "$APP"/. "$DST"/
ditto "$ROOT/Tools/tweaksettings/TSImageGuard.dylib" "$DST/TSImageGuard.dylib"

# The guest payload is the same app under the guest bundle identifier.
rm -rf "$GUEST"
mkdir -p "$GUEST"
ditto "$DST"/. "$GUEST"/
plutil -replace CFBundleIdentifier -string com.creaturecoding.tweaksettings.guest "$GUEST/Info.plist"

plutil -remove UIRequiredDeviceCapabilities "$DST/Info.plist" 2>/dev/null || true
plutil -remove UILaunchStoryboardName "$DST/Info.plist" 2>/dev/null || true
plutil -replace UIDesignRequiresCompatibility -bool YES "$DST/Info.plist" 2>/dev/null \
    || plutil -insert UIDesignRequiresCompatibility -bool YES "$DST/Info.plist"
plutil -replace MinimumOSVersion -string 17.0 "$DST/Info.plist" 2>/dev/null \
    || plutil -insert MinimumOSVersion -string 17.0 "$DST/Info.plist"
plutil -remove UIRequiredDeviceCapabilities "$GUEST/Info.plist" 2>/dev/null || true
plutil -remove UILaunchStoryboardName "$GUEST/Info.plist" 2>/dev/null || true
plutil -replace UIDesignRequiresCompatibility -bool YES "$GUEST/Info.plist" 2>/dev/null \
    || plutil -insert UIDesignRequiresCompatibility -bool YES "$GUEST/Info.plist"
plutil -replace MinimumOSVersion -string 17.0 "$GUEST/Info.plist" 2>/dev/null \
    || plutil -insert MinimumOSVersion -string 17.0 "$GUEST/Info.plist"

if [ -n "$IDENTITY" ]; then
    for payload in "$DST" "$GUEST"; do
        codesign --force --sign "$IDENTITY" "$payload/TweakSettings"
        codesign --force --sign "$IDENTITY" "$payload"
    done
fi
echo "TweakSettings payloads: $DST $GUEST"
