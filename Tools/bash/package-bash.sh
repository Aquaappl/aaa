#!/bin/bash
# Build Resources/BashPayload from the Procursus bash binary. No bash source changes:
# the upstream executable is converted to MH_DYLIB (so dlopen accepts it), given an
# @loader_path rpath, and shipped with its @rpath dependencies next to it.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BOOT=${BOOT:-$ROOT/Resources/ProcursusBootstrap}
OUT=${OUT:-$ROOT/Resources/BashPayload}
IDENTITY=${IDENTITY:-${CODESIGN_IDENTITY:?Set IDENTITY or CODESIGN_IDENTITY to your signing identity}}

rm -rf "$OUT"
mkdir -p "$OUT"
cp "$BOOT/bin/bash" "$OUT/bash"
chmod 755 "$OUT/bash"

queue=("$OUT/bash")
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
            src=""
            for d in "$BOOT/usr/lib" "$BOOT/usr/local/lib" "$BOOT/lib"; do
                [ -e "$d/$name" ] && src="$d/$name" && break
            done
            if [ -z "$src" ]; then
                echo "missing dependency: $name (needed by $(basename "$f"))" >&2
                exit 1
            fi
            cp "$src" "$OUT/$name"
            queue+=("$OUT/$name")
            ;;
        esac
    done < <(otool -L "$f" | awk 'NR > 1 { print $1 }')
done

python3 - "$OUT" <<'PY'
import os, struct, sys

out = sys.argv[1]

def patch(path, want_dylib):
    b = bytearray(open(path, 'rb').read())
    magic, cpu, sub, ft, ncmds, sizeofcmds = struct.unpack_from('<IIIIII', b, 0)
    assert magic == 0xfeedfacf, path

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
        struct.pack_into('<I', b, 12, 6)  # MH_DYLIB
        off = 32
        done = False
        for _ in range(ncmds):
            cmd, size = struct.unpack_from('<II', b, off)
            if cmd == 0xe:  # LC_LOAD_DYLINKER -> LC_ID_DYLIB
                assert size >= 32
                struct.pack_into('<IIIIII', b, off, 0xd, size, 24, 2, 0x10000, 0x10000)
                b[off + 24:off + size] = b'\0' * (size - 24)
                inst = os.path.basename(path)
                room = size - 24 - 1
                if len(inst) > room:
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
patch(os.path.join(out, 'bash'), True)
PY

for f in "$OUT"/*.dylib "$OUT"/bash; do
    codesign -f -s "$IDENTITY" "$f" >/dev/null 2>&1 || true
done

echo "--- verify ---"
otool -h "$OUT/bash" | tail -1
otool -L "$OUT/bash" | head -10
echo "rpaths: $(otool -l "$OUT/bash" | grep -A2 LC_RPATH | grep -c path) entries"
du -sh "$OUT"
