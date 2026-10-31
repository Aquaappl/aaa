#!/bin/zsh
# Copies the KGToolsEpoch1..N dylibs next to the host and the LiveProcess appex.
# Does NOT sign anything: the public packager must stay free of developer signing,
# and the dev pipeline (prepare-epochs.sh) signs the copies afterwards.
# dlopen from the app data container is denied by the sandbox, so per-guest copies
# must live inside the bundle; see KGExecBridge.m isolated branch.
set -euo pipefail
APP="${1:?usage: place-epochs.sh <KAGURA.app>}"
N=6
APPEX="$APP/PlugIns/LiveProcess.appex"

for target in "$APP/Frameworks" "$APPEX/Frameworks"; do
    SRC="$target/KGTools.framework/KGTools"
    [ -f "$SRC" ] || { echo "place-epochs: missing $SRC" >&2; exit 1; }
    for i in $(seq 1 $N); do
        cp -f "$SRC" "$target/KGToolsEpoch$i.dylib"
    done
done
echo "epochs placed ($N each in host and appex)"
