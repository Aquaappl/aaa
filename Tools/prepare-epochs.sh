#!/bin/zsh
# Post-build: place the isolated-guest epoch dylibs into the app bundle and
# re-sign the app so the epoch files are covered by CodeResources.
# dlopen from the app data container is denied by the sandbox, so per-guest
# copies must live inside the bundle; see SBHExecBridge.m isolated branch.
set -e
APP="${1:-$(cd "$(dirname "$0")/.." && pwd)/DerivedData/Build/Products/Debug-iphoneos/KAGURA.app}"
IDENT="${2:-${CODESIGN_IDENTITY:-Apple Development}}"
N=6
FW="$APP/Frameworks"
SRC="$FW/SBHTools.framework/SBHTools"
[ -f "$SRC" ] || { echo "SBHTools missing"; exit 1; }

for i in $(seq 1 $N); do
    cp -f "$SRC" "$FW/SBHToolsEpoch$i.dylib"
    codesign -f -s "$IDENT" "$FW/SBHToolsEpoch$i.dylib" >/dev/null 2>&1
done
echo "epochs placed ($N)"

ENT=$(mktemp -t sbh-ent)
codesign -d --entitlements :"$ENT" "$APP/KAGURA" 2>/dev/null
codesign --force --sign "$IDENT" --entitlements "$ENT" "$APP" 2>/dev/null
codesign --verify --strict "$APP" && echo "codesign OK"
