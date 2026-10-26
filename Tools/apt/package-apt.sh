#!/bin/bash
# Build Resources/APTPayload: the bootstrap's apt-get/apt converted to in-process dylibs.
#
# KAGURA cannot fork, so the real apt binaries are loaded into the host process instead. For that
# they must be MH_DYLIB (dlopen refuses MH_EXECUTE) with an LC_ID_DYLIB, and they must find their
# bootstrap libraries without a real /var/jb: every image gets an "@loader_path" rpath and all
# @rpath dependencies are copied next to them.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BOOT=${BOOT:-$ROOT/Resources/ProcursusBootstrap}
OUT=${OUT:-$ROOT/Resources/APTPayload}
IDENTITY=${IDENTITY:-${CODESIGN_IDENTITY:?Set IDENTITY or CODESIGN_IDENTITY to your signing identity}}

rm -rf "$OUT"
mkdir -p "$OUT"

for b in apt-get apt apt-config gpgv; do
    cp "$BOOT/usr/bin/$b" "$OUT/$b"
done

# Pull in every @rpath dependency, transitively. Everything lands in one flat directory so a
# single "@loader_path" rpath per image resolves the whole set.
queue=("$OUT/apt-get" "$OUT/apt" "$OUT/apt-config" "$OUT/gpgv")
seen=""
while [ ${#queue[@]} -gt 0 ]; do
    f="${queue[0]}"
    queue=("${queue[@]:1}")
    while read -r dep; do
        case "$dep" in
        @rpath/*)
            name=${dep#@rpath/}
            case " $seen " in *" $name "*) continue ;; esac
            seen="$seen $name"
            if [ ! -e "$BOOT/usr/lib/$name" ]; then
                echo "missing dependency: $name (needed by $(basename "$f"))" >&2
                exit 1
            fi
            cp "$BOOT/usr/lib/$name" "$OUT/$name"
            queue+=("$OUT/$name")
            ;;
        esac
    done < <(otool -L "$f" | awk 'NR > 1 { print $1 }')
done

# Mach-O surgery: executables -> dylibs, and give every image an @loader_path rpath.
python3 - "$OUT" <<'PY'
import os, struct, sys

out = sys.argv[1]

# dyld identifies an image by its install name: if a *host app* (Sileo) already loaded
# "@rpath/libzstd.1.dylib" (its bundled 1.4.9, which lacks ZSTD_compressStream), libapt-pkg's
# dependency on the same name binds to that copy and every apt-config/apt dlopen fails. Renaming
# the payload's copies keeps them private to this payload. Same length, so the string can be
# rewritten in place.
RENAME = {'libzstd.1.dylib': 'zstdsbh.1.dylib', 'liblzma.5.dylib': 'lzmasbh.5.dylib'}
LOADCMDS = (0xc, 0x18 | 0x80000000, 0xd, 0x1f | 0x80000000, 0x23 | 0x80000000)  # LOAD/REEXPORT/ID/WEAK/DELAYED

def rename_deps(b, ncmds):
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', b, off)
        if cmd in LOADCMDS and size > 24:
            so = struct.unpack_from('<I', b, off + 8)[0]
            if 24 <= so < size:
                raw = bytes(b[off + so:off + size]).split(b'\0')[0]
                base = os.path.basename(raw.decode())
                if base in RENAME:
                    new = (os.path.dirname(raw.decode()) + '/' + RENAME[base]).encode()
                    assert len(new) == len(raw), (path, raw, new)
                    b[off + so:off + so + len(new)] = new
        off += size

def patch(path, want_dylib):
    b = bytearray(open(path, 'rb').read())
    magic, cpu, sub, ft, ncmds, sizeofcmds = struct.unpack_from('<IIIIII', b, 0)
    assert magic == 0xfeedfacf, path
    rename_deps(b, ncmds)

    rpaths = set()
    off = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', b, off)
        if cmd == 0x8000001c:
            p = struct.unpack_from('<I', b, off + 8)[0]
            rpaths.add(bytes(b[off + p:off + size]).split(b'\0')[0])
        off += size

    if want_dylib:
        assert ft == 2, (path, ft)
        struct.pack_into('<I', b, 12, 6)
        off = 32
        done = False
        for _ in range(ncmds):
            cmd, size = struct.unpack_from('<II', b, off)
            if cmd == 0xe:  # LC_LOAD_DYLINKER -> LC_ID_DYLIB
                assert size >= 32
                struct.pack_into('<IIIIII', b, off, 0xd, size, 24, 2, 0x10000, 0x10000)
                b[off + 24:off + size] = b'\0' * (size - 24)
                # Each image needs its own install name: dyld identifies images by it, so a
                # shared name makes a later dlopen() return the earlier image.
                inst = os.path.basename(path)
                room = size - 24 - 1
                if len(inst) > room:          # LC_LOAD_DYLINKER is only 32 bytes long
                    import zlib
                    inst = inst[:room - 3] + '-%02x' % (zlib.adler32(inst.encode()) & 0xFF)
                b[off + 24:off + 24 + len(inst) + 1] = inst.encode() + b'\0'
                done = True
                break
            off += size
        assert done, 'LC_LOAD_DYLINKER missing in ' + path

    if b'@loader_path' not in rpaths:
        header_end = 32 + sizeofcmds
        ceiling = 1 << 62
        off = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from('<II', b, off)
            if cmd == 0x19:  # LC_SEGMENT_64
                fileoff = struct.unpack_from('<Q', b, off + 40)[0]
                nsects = struct.unpack_from('<I', b, off + 64)[0]
                if fileoff == 0:
                    for s in range(nsects):
                        so = struct.unpack_from('<I', b, off + 72 + s * 80 + 48)[0]
                        if so:
                            ceiling = min(ceiling, so)
            off += size
        name = b'@loader_path\0'
        cmdsize = (12 + len(name) + 7) & ~7
        assert header_end + cmdsize <= ceiling, (path, header_end, cmdsize, ceiling)
        assert set(b[header_end:header_end + cmdsize]) <= {0}, 'header slack not zero: ' + path
        struct.pack_into('<III', b, header_end, 0x8000001c, cmdsize, 12)
        b[header_end + 12:header_end + 12 + len(name)] = name
        struct.pack_into('<II', b, 16, ncmds + 1, sizeofcmds + cmdsize)
        print('rpath  ', os.path.basename(path))
    if want_dylib:
        print('dylib  ', os.path.basename(path))
    open(path, 'wb').write(b)

for name in sorted(os.listdir(out)):
    if name.endswith('.dylib'):
        patch(os.path.join(out, name), False)
for name in ('apt-get', 'apt', 'apt-config', 'gpgv'):
    patch(os.path.join(out, name), True)
PY

# gpgv keeps process-global initialization state and cannot run twice in one
# image. Provide a few uniquely-named copies so each invocation can dlopen a
# fresh image, mirroring the KGToolsEpoch slots used for dpkg.
python3 - "$OUT" <<'PY'
import struct, sys
out = sys.argv[1]
source = out + '/gpgv'
data = bytearray(open(source, 'rb').read())
magic, cpu, sub, ft, ncmds, sizeofcmds = struct.unpack_from('<IIIIII', data, 0)
assert magic == 0xfeedfacf and ft == 6
for i in range(1, 17):
    name = ('gpgv%d' % i).encode()
    copy = bytearray(data)
    off = 32
    found = False
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', copy, off)
        if cmd == 0xd:  # LC_ID_DYLIB
            so = struct.unpack_from('<I', copy, off + 8)[0]
            assert len(name) + 1 <= size - so
            copy[off + so:off + size] = b'\0' * (size - so)
            copy[off + so:off + so + len(name) + 1] = name + b'\0'
            found = True
            break
        off += size
    assert found, 'LC_ID_DYLIB missing'
    open(out + '/gpgv%d' % i, 'wb').write(copy)
PY

# rename the payload's private codec copies so their install names match the rewritten deps
for pair in libzstd.1.dylib:zstdsbh.1.dylib liblzma.5.dylib:lzmasbh.5.dylib; do
    src=${pair%%:*}; dst=${pair##*:}
    [ -e "$OUT/$src" ] && mv "$OUT/$src" "$OUT/$dst"
done

for f in "$OUT"/*.dylib "$OUT"/apt-get "$OUT"/apt "$OUT"/apt-config "$OUT"/gpgv*; do
    codesign -f -s "$IDENTITY" "$f" >/dev/null 2>&1
done

echo "--- verify ---"
for f in apt-get apt apt-config gpgv; do
    otool -h "$OUT/$f" | tail -1
    otool -l "$OUT/$f" | grep -A2 LC_ID_DYLIB | grep name
done
echo "rpath: $(otool -l "$OUT/apt-get" | grep -A2 LC_RPATH | grep -c path) entries"
du -sh "$OUT"
