#!/usr/bin/env python3
"""Create a harmless rootless deb for Sileo -> apt -> dpkg integration tests."""
import argparse
import io
from pathlib import Path
import tarfile

PACKAGE = "jp.amania.kagura.install-probe"
PAYLOAD = b"kagura-real-dpkg-placement-v1\n"


def tar_gz(files):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz", format=tarfile.USTAR_FORMAT) as archive:
        directories = set()
        for name, content in files.items():
            parents = list(Path(name).parents)[:-1]
            for parent in reversed(parents):
                directory = str(parent)
                if directory in directories:
                    continue
                entry = tarfile.TarInfo("./" + directory)
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                archive.addfile(entry)
                directories.add(directory)
            entry = tarfile.TarInfo("./" + name)
            entry.size = len(content)
            entry.mode = 0o644
            archive.addfile(entry, io.BytesIO(content))
    return output.getvalue()


def make_deb(path):
    control = (f"Package: {PACKAGE}\nVersion: 1.0\nArchitecture: iphoneos-arm64\n"
               "Maintainer: KAGURA integration test\nSection: Tests\n"
               "Description: Harmless real dpkg placement verification\n").encode()
    members = {"debian-binary": b"2.0\n", "control.tar.gz": tar_gz({"control": control}),
               "data.tar.gz": tar_gz({"var/jb/usr/share/kagura-install-probe/payload.txt": PAYLOAD})}
    with path.open("wb") as output:
        output.write(b"!<arch>\n")
        for name, content in members.items():
            header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(content):<10}`\n"
            assert len(header) == 60
            output.write(header.encode())
            output.write(content)
            if len(content) % 2:
                output.write(b"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    make_deb(args.output)
    print(args.output)
