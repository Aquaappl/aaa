#!/bin/zsh
# Copies KGToolsEpoch1..N next to an embedded KGTools framework. Run this in a
# target's post-build script so the copies exist before Xcode signs that bundle;
# doing it later (as the IPA packager does) needs the bundle to be re-signed.
set -euo pipefail
FW="${1:?usage: place-epochs-frameworks.sh <Frameworks directory> [signing identity]}"
IDENT="${2:-}"
N=6
SRC="$FW/KGTools.framework/KGTools"
[ -f "$SRC" ] || { echo "place-epochs: missing $SRC" >&2; exit 1; }
for i in $(seq 1 $N); do
    cp -f "$SRC" "$FW/KGToolsEpoch$i.dylib"
    # A plain copy keeps the framework's embedded Info.plist and identifier, and
    # iOS rejects that as a standalone dylib ("invalid Info.plist"). Re-sign the
    # copy so its identifier matches its filename and the seal is self-consistent.
    [ -n "$IDENT" ] && /usr/bin/codesign --force --sign "$IDENT" "$FW/KGToolsEpoch$i.dylib"
done
echo "epochs placed ($N in $FW)"
