#!/bin/bash
# Install an IPA into KAGURA, launch it as a guest, and save a compatibility report.
#
#   Tools/tests/ipa-compat.sh /path/to/App.ipa
#   DEVICE=<udid> Tools/tests/ipa-compat.sh /path/to/App.ipa
#
# The report contains the launcher log lines, the key window/root controller, and a
# screenshot. A successful launch is "driver: guest UI up ... root=<non-nil>" followed
# by a visible app screen; the screenshot still needs human review for blank/partial UI.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEVICE=${DEVICE:?set DEVICE to the target device UDID}
BUNDLE_ID=${BUNDLE_ID:-jp.amania.kagura}
IPA=${1:?usage: ipa-compat.sh /path/to/App.ipa}
IPA=$(cd "$(dirname "$IPA")" && pwd)/$(basename "$IPA")

APP=$(unzip -Z1 "$IPA" | awk -F/ '/^Payload\/[^\/]+\.app\/$/ { print $2; exit }' || true)
[ -n "$APP" ] || { echo "no Payload/*.app in $IPA" >&2; exit 2; }
APP_NAME=${APP%.app}
CONTAINER="${APP_NAME}Data"
TMP=$(mktemp -d /tmp/kagura-compat.XXXXXX)
unzip -p "$IPA" "Payload/$APP/Info.plist" > "$TMP/Info.plist"
BUNDLE=$(plutil -extract CFBundleIdentifier raw -o - "$TMP/Info.plist" 2>/dev/null || echo unknown)
DISPLAY=$(plutil -extract CFBundleDisplayName raw -o - "$TMP/Info.plist" 2>/dev/null || echo "$APP_NAME")
STAMP=$(date +%Y%m%d-%H%M%S)
OUT="$ROOT/build/minish-tests/compat/${APP_NAME}-${STAMP}"
mkdir -p "$OUT"

echo "[compat] app=$APP bundle=$BUNDLE display=$DISPLAY"
echo "[compat] report=$OUT"

xcrun devicectl device copy to --device "$DEVICE" --domain-type appDataContainer \
  --domain-identifier "$BUNDLE_ID" --source "$IPA" --destination Documents/compat.ipa >/dev/null

xcrun devicectl device process launch --device "$DEVICE" --terminate-existing \
  -e "{\"KAGURA_IPA_PROBE\":\"Documents/compat.ipa\"}" "$BUNDLE_ID" >/dev/null

# The installer runs in the background after launch.
sleep "${INSTALL_WAIT:-60}"

# Snapshot the log before the launch so the report only contains this run.
xcrun devicectl device copy from --device "$DEVICE" --domain-type appDataContainer \
  --domain-identifier "$BUNDLE_ID" --source tmp/kagura.log --destination "$OUT/prelaunch.log" >/dev/null 2>&1 || true
PRE_LINES=$(wc -l < "$OUT/prelaunch.log" 2>/dev/null || echo 0)

xcrun devicectl device process launch --device "$DEVICE" --terminate-existing \
  -e "{\"KAGURA_GUEST_AUTOLAUNCH\":\"1\",\"KAGURA_GUEST_TARGET\":\"$APP:$CONTAINER:$APP_NAME\"}" \
  "$BUNDLE_ID" >/dev/null
sleep "${LAUNCH_WAIT:-15}"

xcrun devicectl device copy from --device "$DEVICE" --domain-type appDataContainer \
  --domain-identifier "$BUNDLE_ID" --source tmp/kagura.log --destination "$OUT/kagura.log" >/dev/null 2>&1 || true
xcrun devicectl device copy from --device "$DEVICE" --domain-type appDataContainer \
  --domain-identifier "$BUNDLE_ID" --source Documents/bindfs/eblog.txt --destination "$OUT/eblog.txt" >/dev/null 2>&1 || true
xcrun devicectl device capture screenshot --device "$DEVICE" --destination "$OUT/screenshot.png" >/dev/null 2>&1 || true

{
  echo "# IPA compatibility: $DISPLAY"
  echo
  echo "- IPA: \`$IPA\`"
  echo "- Bundle: \`$BUNDLE\`"
  echo "- App: \`$APP\`"
  echo "- Container: \`$CONTAINER\`"
  echo "- Time: $STAMP"
  echo
  echo '## Launch result'
  echo '```text'
  tail -n +"$((PRE_LINES + 1))" "$OUT/kagura.log" 2>/dev/null | \
    grep -E '\[ipa\] probe|driver: storyboard|dynamic scene|adopted .*window|driver: guest UI up|invokeAppMain returned|Library not loaded|uncaught exception|duplicate LC_RPATH' | \
    tail -30 || echo '(no matching log lines)'
  echo '```'
} > "$OUT/report.md"

cat "$OUT/report.md"
