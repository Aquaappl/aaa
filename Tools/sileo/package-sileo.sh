#!/bin/bash
# Package the locally built Sileo.app as KAGURA's Resources/SileoPayload.
#
# The appex guest loader expects a Mach-O filetype MH_DYLIB (the shipped payload is
# filetype 6) signed with the same Apple Development identity as KAGURA, because the binary is
# dlopen()ed into LiveProcess.appex, never the host's guest UI backend. Replicate it:
#   build (MH_EXECUTE) -> patch filetype 2 -> 6 -> sign -> copy into Resources/SileoPayload
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BOOT=${BOOT:-$ROOT/Resources/ProcursusBootstrap}
SRC=${SILEO_BUILD:-$HOME/Library/Developer/sileo-build}/Build/Products/Release-iphoneos/Sileo.app
DST=$ROOT/Resources/SileoPayload
IDENTITY=${IDENTITY:-${CODESIGN_IDENTITY:?Set IDENTITY or CODESIGN_IDENTITY to your signing identity}}

# Build inputs live under ~/Library/Developer on purpose. They used to sit in /tmp, the OS cleared
# it, and the Sileo source tree together with every local patch went with it.
[ -x "$SRC/Sileo" ] || { echo "missing built app at $SRC (build it, then re-run)" >&2; exit 1; }

STAGE=$(dirname "$SRC")/SileoPayload.new
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp -R "$SRC"/. "$STAGE"/

# The codec dylibs are prebuilt and not produced by the build. The stock app ships *stub*
# copies (libzstd's ZSTD_createDCtx is literally "mov x0,#0; ret"), so every .zst/.xz index
# fails to decompress and the package list stays empty. Take the real ones from the bootstrap;
# they depend on libiosexec, which must come along.
for d in liblzma.5.dylib libzstd.1.dylib libiosexec.1.dylib; do
  src="$BOOT/usr/lib/$d"
  [ -e "$src" ] || src="$DST/$d"
  [ -e "$src" ] && cp "$src" "$STAGE/$d"
done
if [ ! -e "$STAGE/PkgInfo" ] && [ -e "$DST/PkgInfo" ]; then cp "$DST/PkgInfo" "$STAGE/PkgInfo"; fi

# the source project uses com.amywhile.sileo; the host registers the guest as
# org.coolstar.SileoStore (container name, prefs domain, icon metadata), so keep that id.
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier org.coolstar.SileoStore" "$STAGE/Info.plist"
# Keep the pre-iOS 26 appearance. Built against the iOS 27 SDK the app would otherwise adopt
# Liquid Glass, whose glass chrome and new tab bar sit oddly inside the host's own window.
/usr/libexec/PlistBuddy -c "Add :UIDesignRequiresCompatibility bool true" "$STAGE/Info.plist" 2>/dev/null \
  || /usr/libexec/PlistBuddy -c "Set :UIDesignRequiresCompatibility true" "$STAGE/Info.plist"

python3 - "$STAGE/Sileo" <<'PY'
import struct, sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
magic, cpu, sub, ft, ncmds, sizeofcmds = struct.unpack_from('<IIIIII', b, 0)
assert magic == 0xfeedfacf, hex(magic)

# dyld refuses to dlopen an MH_DYLIB that has no LC_ID_DYLIB, and an executable carries
# LC_LOAD_DYLINKER instead. Both commands are 32 bytes here, so convert in place: that keeps
# ncmds/sizeofcmds and every following command offset intact.
off = 32
converted = False
for _ in range(ncmds):
    cmd, size = struct.unpack_from('<II', b, off)
    if cmd == 0xe:  # LC_LOAD_DYLINKER -> LC_ID_DYLIB
        assert size >= 32, size
        name = b'Sileo\x00'
        struct.pack_into('<IIIIII', b, off, 0xd, size, 24, 2, 0x10000, 0x10000)
        b[off + 24:off + size] = b'\x00' * (size - 24)
        b[off + 24:off + 24 + len(name)] = name
        converted = True
        break
    off += size
assert converted, 'LC_LOAD_DYLINKER not found'

# UIKit decides whether the app adopts Liquid Glass from the SDK it was linked against, and on
# iOS 27 the UIDesignRequiresCompatibility key is ignored. Report having been linked against 18.0
# so the guest keeps the appearance its UI was written for - in particular the popup bar it uses
# for the download queue hooks the legacy tab bar layout.
off = 32
for _ in range(ncmds):
    cmd, size = struct.unpack_from('<II', b, off)
    if cmd == 0x32:  # LC_BUILD_VERSION: platform, minos, sdk, ntools
        sdk = struct.unpack_from('<I', b, off + 16)[0]
        if sdk != 0x120000:
            struct.pack_into('<I', b, off + 16, 0x120000)
            print('patched LC_BUILD_VERSION sdk %#x -> 0x120000 (18.0)' % sdk)
        break
    off += size

# The two codec dylibs ship next to the binary and are referenced as @rpath/..., so the binary
# needs an "@loader_path" rpath. The app target does not emit one (the stock payload carries it
# because it was patched the same way), so append it to the load command region, which sits well
# before the first section's file offset.
rpaths = set()
off = 32
for _ in range(ncmds):
    cmd, size = struct.unpack_from('<II', b, off)
    if cmd == 0x8000001c:  # LC_RPATH
        pth = struct.unpack_from('<I', b, off + 8)[0]
        rpaths.add(bytes(b[off + pth:off + size]).split(b'\x00')[0])
    off += size

if b'@loader_path' not in rpaths:
    name = b'@loader_path\x00'
    cmdsize = (12 + len(name) + 7) & ~7
    end = 32 + sizeofcmds
    # first section file offset of the __TEXT segment: hard ceiling for the header region
    ceiling = 1 << 62
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', b, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            fileoff = struct.unpack_from('<Q', b, off + 40)[0]
            nsects = struct.unpack_from('<I', b, off + 64)[0]
            if fileoff == 0:
                for s in range(nsects):
                    sec = off + 72 + s * 80
                    so = struct.unpack_from('<I', b, sec + 48)[0]
                    if so:
                        ceiling = min(ceiling, so)
        off += size
    assert end + cmdsize <= ceiling, (end, cmdsize, ceiling)
    assert set(b[end:end + cmdsize]) <= {0}, 'header slack is not zero-filled'
    struct.pack_into('<III', b, end, 0x8000001c, cmdsize, 12)
    b[end + 12:end + 12 + len(name)] = name
    struct.pack_into('<II', b, 16, ncmds + 1, sizeofcmds + cmdsize)
    print('appended LC_RPATH @loader_path (cmdsize %d)' % cmdsize)

if ft == 2:
    struct.pack_into('<I', b, 12, 6)
    print('patched MH_EXECUTE -> MH_DYLIB, LC_LOAD_DYLINKER -> LC_ID_DYLIB')
elif ft == 6:
    print('filetype already MH_DYLIB; LC_LOAD_DYLINKER -> LC_ID_DYLIB')
else:
    raise SystemExit('unexpected filetype %d' % ft)
open(p, 'wb').write(b)
PY

# sign inner binaries first, then the bundle
for f in "$STAGE"/*.dylib; do
  [ -e "$f" ] && codesign -f -s "$IDENTITY" "$f"
done
codesign -f -s "$IDENTITY" "$STAGE/Sileo"
rm -rf "$STAGE/_CodeSignature"
codesign -f -s "$IDENTITY" "$STAGE"

echo "--- verify ---"
otool -h "$STAGE/Sileo" | tail -2
codesign -dvv "$STAGE/Sileo" 2>&1 | grep -E "Identifier|Authority|TeamIdentifier" | head -4

# install
rm -rf "$DST"
cp -R "$STAGE" "$DST"
echo "installed -> $DST"
du -sh "$DST"
