"""Convert a thin arm64 app to the LC_MAIN-preserving LiveProcess format."""
import pathlib
import struct
import sys

path = pathlib.Path(sys.argv[1])
data = bytearray(path.read_bytes())
magic, _, _, kind, count, size = struct.unpack_from('<6I', data)
assert magic == 0xFEEDFACF, 'Expected thin 64-bit Mach-O (build arm64 only)'
assert kind in (2, 6), 'Expected executable or converted dylib'
offset = 32
has_main = False
has_id = False
for _ in range(count):
    command, length = struct.unpack_from('<2I', data, offset)
    assert length >= 8 and offset + length <= 32 + size
    has_main |= command == 0x80000028
    has_id |= command == 0xD
    if command == 0xE:
        assert length >= 32
        struct.pack_into('<6I', data, offset, 0xD, length, 24, 0, 0x10000, 0x10000)
        data[offset + 24:offset + length] = b'\0' * (length - 24)
        data[offset + 24:offset + 27] = b'KG\0'
        has_id = True
    offset += length
assert has_main and has_id, 'LiveProcess requires LC_MAIN and LC_ID_DYLIB'
struct.pack_into('<I', data, 12, 6)
path.write_bytes(data)
