#!/bin/bash
# Static + fixture tests for the public packaging path. No signing identity needed.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/kagura-pkg.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

# 1. place-epochs creates the six copies for host AND appex, byte-identical, unsigned.
APP="$TMP/KAGURA.app"
mkdir -p "$APP/Frameworks/KGTools.framework" "$APP/PlugIns/LiveProcess.appex/Frameworks/KGTools.framework"
printf 'host-kgtools' > "$APP/Frameworks/KGTools.framework/KGTools"
printf 'appex-kgtools' > "$APP/PlugIns/LiveProcess.appex/Frameworks/KGTools.framework/KGTools"
/bin/zsh "$ROOT/Tools/place-epochs.sh" "$APP" > /dev/null
for i in 1 2 3 4 5 6; do
    cmp -s "$APP/Frameworks/KGToolsEpoch$i.dylib" "$APP/Frameworks/KGTools.framework/KGTools"
    cmp -s "$APP/PlugIns/LiveProcess.appex/Frameworks/KGToolsEpoch$i.dylib" \
           "$APP/PlugIns/LiveProcess.appex/Frameworks/KGTools.framework/KGTools"
done
echo "PASS: place-epochs copies host + appex epochs"

# 2. a missing appex KGTools is a hard failure, not a silent skip.
rm "$APP/PlugIns/LiveProcess.appex/Frameworks/KGTools.framework/KGTools"
if /bin/zsh "$ROOT/Tools/place-epochs.sh" "$APP" > /dev/null 2>&1; then
    echo "FAIL: place-epochs accepted a bundle without appex KGTools" >&2; exit 1
fi
echo "PASS: place-epochs rejects an incomplete bundle"

# 3. the packager creates and checks the epochs, and never signs.
grep -q 'place-epochs.sh' "$ROOT/Tools/make-ipa.sh"
grep -q 'KGToolsEpoch\$i.dylib' "$ROOT/Tools/make-ipa.sh"
if grep -nE '(^|[^a-z_-])(codesign|ldid|zsign)[[:space:]]+(-|--)' "$ROOT/Tools/make-ipa.sh" "$ROOT/Tools/place-epochs.sh"; then
    echo "FAIL: public packager contains signing" >&2; exit 1
fi
echo "PASS: make-ipa wires epochs, no signing in packager"

# 4. launch-request secrets are never logged whole.
if grep -nE 'KGGuestLogf\("[^"]*appInfo=%@"' "$ROOT/LiveProcess/main.m"; then
    echo "FAIL: whole appInfo logged (contains signing credentials)" >&2; exit 1
fi
if grep -nE 'KGGuestLogf\([^;]*(retrievedAppInfo|\bappInfo\))' "$ROOT/LiveProcess/main.m" | grep -v KGAppInfoLogSummary; then
    echo "FAIL: appInfo passed to a log call" >&2; exit 1
fi
if grep -nE 'KGGuestLogf\("url:[^;]*absoluteString' "$ROOT/LiveProcess/main.m"; then
    echo "FAIL: full URL logged" >&2; exit 1
fi
echo "PASS: no secret/URL logging in LiveProcess"
