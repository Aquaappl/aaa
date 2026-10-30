#!/bin/bash
# Verify the Cephei shim builds and exports the symbols tweaks link against.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$(mktemp -d)/KGCephei.dylib
trap 'rm -rf "$(dirname "$OUT")"' EXIT

"$ROOT/Tools/build-kgcephei-shim.sh" "$OUT" >/dev/null

nm -gU "$OUT" | grep -q '_OBJC_CLASS_\$_HBPreferences' || {
    echo "missing HBPreferences" >&2; exit 1; }
nm -gU "$OUT" | grep -q '_OBJC_CLASS_\$_HBRespringController' || {
    echo "missing HBRespringController" >&2; exit 1; }
for symbol in HBLog HBLogDebug HBLogInfo HBLogWarn HBLogError; do
    nm -gU "$OUT" | grep -q " _$symbol\$" || {
        echo "missing $symbol" >&2; exit 1; }
done
nm -gU "$OUT" | grep -q '_HBPreferencesDidChangeNotification' || {
    echo "missing HBPreferencesDidChangeNotification" >&2; exit 1; }

echo "PASS: cephei shim exports (HBPreferences, HBRespringController, HBLog*)"
