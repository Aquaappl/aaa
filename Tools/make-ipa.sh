#!/bin/zsh
# Build an unsigned KAGURA.ipa for sideloading (AltStore, SideStore, Sideloadly, ...).
#
# The IPA is intentionally unsigned and carries no provisioning profile: the
# sideloading tool signs it with the user's certificate. Debug-only payloads
# (the app extension, the probe framework and the staging identity) are removed.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CONFIG=Release
DERIVED="$ROOT/build"
OUT="$ROOT/dist"

cd "$ROOT"

command -v xcodegen >/dev/null || { echo "xcodegen is required (brew install xcodegen)" >&2; exit 1; }
xcodegen generate >/dev/null

xcodebuild \
    -project "$ROOT/KAGURA.xcodeproj" \
    -scheme KAGURA \
    -configuration "$CONFIG" \
    -destination 'generic/platform=iOS' \
    -derivedDataPath "$DERIVED" \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    build

APP="$DERIVED/Build/Products/$CONFIG-iphoneos/KAGURA.app"
[ -d "$APP" ] || { echo "missing build product: $APP" >&2; exit 1; }

# Debug-only pieces, plus the bootstrap: redistributing a Procursus bootstrap
# means redistributing every package inside it, and the app-side import flow is
# where a user supplies their own.
rm -rf "$APP/PlugIns" "$APP/P12" "$APP/ProcursusBootstrap"
rm -rf "$APP/Frameworks/KGProbeTool.framework"
rm -f "$APP/embedded.mobileprovision"

# Stale signatures must not survive into an unsigned IPA.
find "$APP" -type d \( -name _CodeSignature -o -name SC_Info \) -prune -exec rm -rf {} +

for forbidden in PlugIns P12 ProcursusBootstrap Frameworks/KGProbeTool.framework embedded.mobileprovision; do
    if [ -e "$APP/$forbidden" ]; then
        echo "release payload still contains $forbidden" >&2
        exit 1
    fi
done

for required in Frameworks/KGTools.framework/KGTools SileoPayload SileoPayload/Sileo; do
    if [ ! -e "$APP/$required" ]; then
        echo "release payload is missing $required" >&2
        exit 1
    fi
done

VERSION=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Info.plist")
IPA="$OUT/KAGURA-$VERSION.ipa"

rm -rf "$OUT/Payload"
mkdir -p "$OUT/Payload"
cp -R "$APP" "$OUT/Payload/KAGURA.app"
rm -f "$IPA"
(cd "$OUT" && zip -qry "$IPA" Payload)
rm -rf "$OUT/Payload"

echo "$IPA"
