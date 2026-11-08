#!/bin/zsh
# Build an unsigned KAGURA.ipa for sideloading (AltStore, SideStore, Sideloadly, ...).
#
# The IPA is intentionally unsigned and carries no provisioning profile: the
# sideloading tool signs it with the user's certificate. Debug-only payloads
# (the app extension, the probe framework and the staging identity) are removed.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
# KAGURA_IPA_CONFIG=Debug ./Tools/make-ipa.sh builds the debug configuration
# (useful while a release-configuration defect is under investigation).
CONFIG="${KAGURA_IPA_CONFIG:-Release}"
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
# where a user supplies their own. PlugIns (LiveProcess.appex) STAYS: the apex
# backend runs every guest in that extension, and KGProbeTool.framework STAYS:
# the diagnostics probes dlopen it by path.
rm -rf "$APP/P12" "$APP/ProcursusBootstrap"
rm -f "$APP/embedded.mobileprovision"

# Stale signatures must not survive into an unsigned IPA.
find "$APP" -type d \( -name _CodeSignature -o -name SC_Info \) -prune -exec rm -rf {} +

for forbidden in P12 ProcursusBootstrap embedded.mobileprovision; do
    if [ -e "$APP/$forbidden" ]; then
        echo "release payload still contains $forbidden" >&2
        exit 1
    fi
done

# Preference bundles are staged at runtime from the installed package tree
# (KGTweakSettingsSyncGuestContent); a shipped copy would pin one tweak's
# version into the IPA and defeat updates through the package manager.
# Incremental builds can leave stale copies behind, so prune and then verify.
find "$APP" -path '*/PreferenceBundles/*' -name '*.bundle' -prune -exec rm -rf {} +
if [ -n "$(find "$APP" -path '*/PreferenceBundles/*' -name '*.bundle' -print -quit)" ]; then
    echo "release payload still contains staged preference bundles" >&2
    exit 1
fi

# The isolated-guest engine loads per-guest copies of KGTools by path from inside
# the bundle (host and appex each have their own Frameworks directory). Create them
# here, BEFORE the sideloading tool signs the IPA, so they are covered by its signing.
/bin/zsh "$ROOT/Tools/place-epochs.sh" "$APP"

for required in Frameworks/KGTools.framework/KGTools SileoPayload SileoPayload/Sileo PlugIns/LiveProcess.appex/LiveProcess PlugIns/LiveProcess.appex/Frameworks/KGTools.framework/KGTools Frameworks/KGProbeTool.framework/KGProbeTool CryptoPayload/libcrypto.3.dylib CryptoPayload/ossl-modules/legacy.dylib; do
    if [ ! -e "$APP/$required" ]; then
        echo "release payload is missing $required" >&2
        exit 1
    fi
done

for i in 1 2 3 4 5 6; do
    for epoch in "Frameworks/KGToolsEpoch$i.dylib" "PlugIns/LiveProcess.appex/Frameworks/KGToolsEpoch$i.dylib"; do
        [ -f "$APP/$epoch" ] || { echo "release payload is missing $epoch" >&2; exit 1; }
        cmp -s "$APP/$epoch" "$APP/${epoch%/*}/KGTools.framework/KGTools" || { echo "$epoch differs from KGTools" >&2; exit 1; }
    done
done

# A stale load-time link on a stripped framework kills the app in dyld before
# main; the release payload must not reference anything it does not carry.
# libswiftCompatibility* resolves from the OS at /usr/lib/swift, not the bundle.
for dylib in $(otool -L "$APP/KAGURA" | awk '$1 ~ /^@rpath\// {print $1}'); do
    case "${dylib#@rpath/}" in
        libswift*) continue ;;
    esac
    name=${dylib#@rpath/}
    [ -e "$APP/Frameworks/${name%%.framework/*}.framework/${name##*/}" ] || {
        echo "release binary links $dylib but Frameworks/ does not carry it" >&2
        exit 1
    }
done

VERSION=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Info.plist")
IPA="$OUT/KAGURA-$VERSION.ipa"

rm -rf "$OUT/Payload"
mkdir -p "$OUT/Payload"
cp -R "$APP" "$OUT/Payload/KAGURA.app"
rm -f "$IPA"
(cd "$OUT" && zip -qry "$IPA" Payload)
# Finder can drop .DS_Store into the staging tree while the archive is being
# written; cleanup failure must not fail an otherwise complete IPA.
find "$OUT/Payload" -name .DS_Store -delete 2>/dev/null || true
rm -rf "$OUT/Payload" 2>/dev/null || true

echo "$IPA"
