#!/usr/bin/env python3
"""Inject a dylib into an unsigned KAGURA IPA.

Usage:
    python3 Tools/inject-dylib.py input.ipa /path/FilePickerFix.dylib output.ipa

The dylib is copied to the app root and an LC_LOAD_DYLIB command is added to the
main executable, so dyld loads it at launch. No extension manifest and no host
source change is involved. The sideloading tool signs the patched app, including
the injected dylib.

The Mach-O is only modified in the zero padding between the load commands and
the first section, so segment and symbol offsets stay valid. The input must not
carry an LC_CODE_SIGNATURE; the IPA produced by make-ipa.sh does not.
"""
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_LOAD_DYLIB = 0xC


def fail(message):
    print(f"inject-dylib: {message}", file=sys.stderr)
    raise SystemExit(1)


def patch_macho(executable: Path, load_path: str) -> None:
    data = bytearray(executable.read_bytes())
    if len(data) < 32:
        fail("executable is too small to be a Mach-O")
    magic, _cputype, _cpusubtype, _filetype, ncmds, sizeofcmds, _flags, _reserved = \
        struct.unpack_from("<IiiIIIII", data, 0)
    if magic != MH_MAGIC_64:
        fail(f"unsupported Mach-O magic {magic:#x} (need 64-bit little-endian)")

    commands_end = 32 + sizeofcmds
    lowest_section = None
    offset = 32
    for _ in range(ncmds):
        if offset + 8 > len(data):
            fail("load command table is truncated")
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmdsize < 8 or offset + cmdsize > len(data):
            fail("load command has an invalid size")
        if cmd == LC_CODE_SIGNATURE:
            fail("input executable is signed; inject before signing")
        if cmd in (LC_SEGMENT_64, 0x1):
            nsects_at = offset + (64 if cmd == LC_SEGMENT_64 else 48)
            section_at = offset + (72 if cmd == LC_SEGMENT_64 else 56)
            section_size = 80 if cmd == LC_SEGMENT_64 else 68
            segment_fileoff = struct.unpack_from("<Q", data, offset + 40)[0]
            nsects = struct.unpack_from("<I", data, nsects_at)[0]
            for index in range(nsects):
                start = section_at + index * section_size
                if start + section_size > offset + cmdsize:
                    fail("section table is truncated")
                size = struct.unpack_from("<Q", data, start + 32)[0]
                fileoff = struct.unpack_from("<I", data, start + 48)[0]
                if size and fileoff:
                    candidate = segment_fileoff + fileoff
                    if candidate >= commands_end:
                        lowest_section = candidate if lowest_section is None else min(lowest_section, candidate)
        if cmd == LC_LOAD_DYLIB:
            name_offset = struct.unpack_from("<I", data, offset + 8)[0]
            start = offset + name_offset
            end = data.find(b"\0", start, offset + cmdsize)
            name = data[start:end if end >= 0 else offset + cmdsize].decode("utf-8", "replace")
            if name == load_path:
                print(f"inject-dylib: {load_path} is already loaded", file=sys.stderr)
                return
        offset += cmdsize
    if offset != commands_end:
        fail("load command sizes do not add up to sizeofcmds")

    name = load_path.encode("utf-8") + b"\0"
    cmdsize = (24 + len(name) + 7) & ~7
    if lowest_section is None or commands_end + cmdsize > lowest_section:
        fail("no room after the load commands; refusing to move sections")
    padding = data[commands_end:commands_end + cmdsize]
    if any(padding):
        fail("load-command padding is not empty; refusing to overwrite it")

    command = struct.pack("<IIIIII", LC_LOAD_DYLIB, cmdsize, 24, 2, 0x10000, 0x10000)
    command += name
    command = command.ljust(cmdsize, b"\0")
    data[commands_end:commands_end + cmdsize] = command
    struct.pack_into("<I", data, 16, ncmds + 1)
    struct.pack_into("<I", data, 20, sizeofcmds + cmdsize)
    executable.write_bytes(data)
    executable.chmod(0o755)


def main() -> None:
    if len(sys.argv) != 4:
        fail("usage: inject-dylib.py input.ipa path/to/library.dylib output.ipa")
    source, dylib, output = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    if not source.is_file():
        fail(f"input IPA not found: {source}")
    if not dylib.is_file():
        fail(f"dylib not found: {dylib}")

    with tempfile.TemporaryDirectory(prefix="kagura-inject-") as scratch:
        scratch = Path(scratch)
        subprocess.run(["unzip", "-q", str(source), "-d", str(scratch)], check=True)
        payload = scratch / "Payload"
        apps = sorted(path for path in payload.glob("*.app") if path.is_dir())
        if len(apps) != 1:
            fail(f"expected exactly one .app in Payload, found {len(apps)}")
        app = apps[0]
        info = plistlib.loads((app / "Info.plist").read_bytes())
        executable = app / info.get("CFBundleExecutable", app.stem)
        if not executable.is_file():
            fail(f"main executable not found: {executable}")

        destination = app / dylib.name
        shutil.copyfile(dylib, destination)
        destination.chmod(0o755)
        load_path = f"@executable_path/{dylib.name}"
        patch_macho(executable, load_path)

        # The patched binary is unsigned on purpose: the sideloading tool signs it.
        for signature in app.rglob("_CodeSignature"):
            shutil.rmtree(signature, ignore_errors=True)

        # zip updates an existing archive and would keep files the new Payload
        # no longer has (for example an older extension-based variant).
        output.unlink(missing_ok=True)
        subprocess.run(["zip", "-qry", str(output.absolute()), "Payload"],
                       cwd=scratch, check=True)

    print(output)


if __name__ == "__main__":
    main()
