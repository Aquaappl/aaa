#!/bin/bash
# Sign host-packaged guest support binaries in the BUILD PRODUCT only. These
# resource folders are not executable bundles, so codesign --deep skips them.
# Never operate on Documents/tweaks, installed packages, or source payloads.
set -euo pipefail
APP="${1:?Usage: sign-guest-support.sh BUILD_PRODUCT.app SIGNING_IDENTITY}"
IDENT="${2:?A signing identity is required}"
case "$APP" in
  *.app) ;;
  *) echo "Expected a built .app bundle" >&2; exit 1 ;;
esac
test -d "$APP"
count=0
while IFS= read -r -d '' directory; do
  while IFS= read -r -d '' binary; do
    description=$(/usr/bin/file -b "$binary")
    case "$description" in
      *Mach-O*'dynamically linked shared library'*)
        /usr/bin/codesign --force --sign "$IDENT" "$binary"
        /usr/bin/codesign --verify --strict "$binary"
        count=$((count + 1))
        ;;
    esac
  done < <(/usr/bin/find "$directory" -type f -print0)
done < <(/usr/bin/find "$APP" -type d -name '*Support' -print0)
# A support folder can also live in an embedded guest app. Its resource seal
# covers those bytes, so re-seal nested apps inside-out before the caller seals
# the outer host. Preserve their existing entitlements and signing metadata.
while IFS= read -r -d '' nested; do
  /usr/bin/codesign --force --sign "$IDENT" \
    --preserve-metadata=identifier,entitlements,requirements,flags "$nested"
  /usr/bin/codesign --verify --strict "$nested"
done < <(/usr/bin/find "$APP" -depth -mindepth 1 -type d -name '*.app' -print0)
echo "guest support binaries signed and verified ($count)"
