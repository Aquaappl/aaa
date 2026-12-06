#!/usr/bin/env bash
# Syntax/semantic check of Escapist's own sources without Xcode (clang + an iOS SDK's headers).
#   SDK=/path/to/iPhoneOS27.0.sdk scripts/check.sh [files…]
# Not a build: catches compile errors before a CI round trip. clang modules don't build against the
# iOS SDK on Linux, so vendored LiveContainer files are checked from a copy whose @import lines are
# turned into plain #imports.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SDK="${SDK:-$HOME/iossdks/iPhoneOS27.0.sdk}"
LC=third_party/livecontainer
COMMON=(-target arm64-apple-ios18.0 -isysroot "$SDK" -iframework "$SDK/System/Library/SubFrameworks"
        -fsyntax-only -fobjc-arc -Wno-nullability-completeness -Wno-objc-root-class -Wno-unused-command-line-argument
        -Wno-availability -Wno-incompatible-pointer-types-discards-qualifiers -ferror-limit=50)
GUEST=(-fapplication-extension -iquote "$LC/LiveContainer" -iquote "$LC/litehook/src" -iquote "$LC/litehook/external/include" -iquote Sources)
HOST=(-iquote "$LC/LiveContainer" -iquote "$LC/MultitaskSupport" -iquote "$LC/litehook/src" -iquote "$LC/litehook/external/include"
      -iquote "$LC/ZSign" -iquote "$LC/ZSign/common" -F third_party/OpenSSL.xcframework/ios-arm64 -iquote Sources)
# Dopamine's UI (the loader): its files include each other by name (Xcode's header map)
DO=(-F third_party/dopamine -iquote Sources/Escapist/UI/Loader)
while read -r d; do DO+=(-iquote "$d"); done < <(find third_party/dopamine/UI -type d)
HOST+=("${DO[@]}")
files=("$@")
if [ ${#files[@]} -eq 0 ]; then
  # .mm (ZSign's C++) is left to Xcode: the SDK's libc++ headers want a newer clang than most Linux hosts have
  mapfile -t files < <(find Sources -name '*.m' -o -name '*.c' | sort)
  # the LiveContainer files project.yml builds
  files+=($(grep -oE 'third_party/livecontainer/LiveContainer/[^ ]+\.(m|c)$' project.yml | sort -u))
  mapfile -t -O "${#files[@]}" files < <(find third_party/dopamine/UI -name '*.m' | sort)
fi
NOMOD=$(mktemp -d); trap 'rm -rf "$NOMOD"' EXIT
cp -R "$LC/LiveContainer" "$NOMOD/LiveContainer"
find "$NOMOD/LiveContainer" -name '*.[hm]' -o -name '*.c' | while read -r h; do
  sed -e 's|^@import Darwin;|#include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n#include <libgen.h>\n#include <fcntl.h>\n#include <dlfcn.h>\n#include <sys/stat.h>\n#include <sys/mman.h>\n#include <mach/mach.h>\n#include <pthread.h>|' -e 's|^@import ObjectiveC;|#include <objc/runtime.h>\n#include <objc/message.h>|' \
      -e 's|^@import MachO;|#include <mach-o/loader.h>\n#include <mach-o/fat.h>\n#include <mach-o/nlist.h>\n#include <mach-o/dyld.h>\n#include <mach-o/dyld_images.h>\n#include <mach-o/getsect.h>\n#include <mach-o/ldsyms.h>|' \
      -e 's|^@import \([A-Za-z]*\);|#import <\1/\1.h>|' -i "$h"
done
cp -R "$LC/litehook" "$NOMOD/litehook" 2>/dev/null
fail=0
for f in "${files[@]}"; do
  case "$f" in
    Sources/LiveProcess/*) inc=("${GUEST[@]}") ;;
    Sources/RootHideInit/*|Sources/SpringBoard/*|Sources/Widget*) inc=("${GUEST[@]:1}") ;;   # apps/libraries, not the extension
    "$LC"/LiveContainer/*) inc=("${GUEST[@]}") ;;   # built into LiveProcess (LCMachOUtils.m also into the host)
    *) inc=("${HOST[@]}") ;;
  esac
  lang=()
  case "$f" in *.mm) lang=(-x objective-c++ -std=gnu++17) ;; *.m) lang=(-x objective-c) ;; *.c) lang=(-x c -std=gnu17) ;; esac
  src="$f"
  case "$f" in "$LC"/LiveContainer/*) src="$NOMOD/LiveContainer/${f#"$LC"/LiveContainer/}"; inc=(-iquote "$NOMOD/LiveContainer" "${inc[@]}") ;; esac
  # file-scope @[…] constants need Xcode 26's clang; older clangs reject them
  out=$(clang "${COMMON[@]}" "${lang[@]}" "${inc[@]}" "$src" 2>&1 | grep -v "initializer element is not a compile-time constant")
  if echo "$out" | grep -q "error:"; then
    echo "=== $f"; echo "$out" | grep -E "error:|note: " | head -40; fail=1
  fi
done
[ $fail -eq 0 ] && echo "check: no errors"
exit $fail
