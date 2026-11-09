#!/bin/zsh
# Post-build: place the isolated-guest epoch dylibs into the app bundle and
# re-sign the app so the epoch files are covered by CodeResources.
# dlopen from the app data container is denied by the sandbox, so per-guest
# copies must live inside the bundle; see KGExecBridge.m isolated branch.
set -e
APP="${1:-$(cd "$(dirname "$0")/.." && pwd)/DerivedData/Build/Products/Debug-iphoneos/KAGURA.app}"
IDENT="${2:-${CODESIGN_IDENTITY:-Apple Development}}"
N=6
FW="$APP/Frameworks"
SRC="$FW/KGTools.framework/KGTools"
[ -f "$SRC" ] || { echo "KGTools missing"; exit 1; }

# Copies are shared with the public packager (Tools/place-epochs.sh); only the
# developer signing below is specific to this pipeline.
if [ -f "$APP/PlugIns/LiveProcess.appex/Frameworks/KGTools.framework/KGTools" ]; then
    /bin/zsh "$(dirname "$0")/place-epochs.sh" "$APP"
else
    for i in $(seq 1 $N); do cp -f "$SRC" "$FW/KGToolsEpoch$i.dylib"; done
fi
for i in $(seq 1 $N); do
    codesign -f -s "$IDENT" "$FW/KGToolsEpoch$i.dylib" >/dev/null 2>&1
done
# KGTools resolves _busybox_main from the flat namespace, so a busybox copy that
# carries another team's signature makes every epoch dlopen fail with ENOEXEC.
for bb in "$APP/libBusyBox.dylib" "$APP/PlugIns/LiveProcess.appex/libBusyBox.dylib"; do
    [ -f "$bb" ] && codesign -f -s "$IDENT" "$bb" >/dev/null 2>&1
done
echo "epochs placed ($N)"

# The LiveProcess appex runs the same isolated-guest engine for Sileo/dpkg. Its
# Frameworks directory is separate from the host's, so provide the epoch copies
# there as well and re-seal the appex before signing the enclosing app.
APPEX="$APP/PlugIns/LiveProcess.appex"
if [ -d "$APPEX" ]; then
    mkdir -p "$APPEX/Frameworks"
    ASRC="$APPEX/Frameworks/KGTools.framework/KGTools"
    if [ -f "$ASRC" ]; then
        for i in $(seq 1 $N); do
            codesign -f -s "$IDENT" "$APPEX/Frameworks/KGToolsEpoch$i.dylib" >/dev/null 2>&1
        done
        AENT=$(mktemp -t sbh-appex-ent)
        codesign -d --entitlements :"$AENT" "$APPEX/LiveProcess" 2>/dev/null || true
        codesign --force --sign "$IDENT" --entitlements "$AENT" "$APPEX" >/dev/null 2>&1
        echo "appex epochs placed ($N)"
    fi
fi

for dylib in "$APP/Extensions/ellekit/KGEllekit.dylib" "$APP/Extensions/substrate/KGCydiaSubstrate.dylib"; do
    if [ -f "$dylib" ]; then
        codesign -f -s "$IDENT" "$dylib" >/dev/null 2>&1 || true
        echo "$(basename "$dylib") signed"
    fi
done

# Arbitrary resource subdirectories are not recursively signed by codesign.
# Seal their executable dependencies before sealing the enclosing host app.
/bin/bash "$(dirname "$0")/sign-guest-support.sh" "$APP" "$IDENT"

ENT=$(mktemp -t sbh-ent)
codesign -d --entitlements :"$ENT" "$APP/KAGURA" 2>/dev/null
codesign --force --sign "$IDENT" --entitlements "$ENT" "$APP" 2>/dev/null
codesign --verify --strict --deep "$APP" >/dev/null 2>&1 && echo "codesign OK"
