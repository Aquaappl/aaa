#!/bin/bash
# Verify the vendored upstream Cephei runtime builds and exposes its classes.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$(mktemp -d)/Cephei.dylib
trap 'rm -rf "$(dirname "$OUT")"' EXIT

"$ROOT/Tools/build-cephei.sh" "$OUT" >/dev/null

for symbol in '_OBJC_CLASS_$_HBPreferences' '_OBJC_CLASS_$_HBPreferencesCore' \
              '_OBJC_CLASS_$_HBRespringController' '_HBPreferencesDidChangeNotification'; do
    nm -gU "$OUT" | grep -q "$symbol" || { echo "missing $symbol" >&2; exit 1; }
done
otool -D "$OUT" | grep -q '/var/jb/Library/Frameworks/Cephei.framework/Cephei' || {
    echo "unexpected install name" >&2; exit 1; }

# The manifest-driven bridge needs a binary next to it.
[ -f "$ROOT/Resources/CompatLibraries/Cephei/Cephei.dylib" ] || {
    echo "CompatLibraries/Cephei/Cephei.dylib missing" >&2; exit 1; }
python3 - "$ROOT/Resources/CompatLibraries/Cephei/manifest.json" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1]))
assert manifest["binary"] == "Cephei.dylib"
assert "Cephei" in manifest["frameworks"]
assert "libCephei.dylib" in manifest["libraries"]
PY

echo "PASS: upstream Cephei runtime exports and bridge manifest"
