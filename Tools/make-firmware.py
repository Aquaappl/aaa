#!/usr/bin/env python3
"""Create a KAGURA firmware archive without embedding credentials."""
import argparse
import hashlib
import json
import os
import pathlib
import posixpath
import stat
import zipfile

parser = argparse.ArgumentParser()
for component in ("bootstrap", "sileo", "apt"):
    parser.add_argument("--" + component, type=pathlib.Path, required=True)
parser.add_argument("--version", required=True)
parser.add_argument("--output", type=pathlib.Path, required=True)
args = parser.parse_args()
manifest = {"format": "kagura-firmware", "formatVersion": 1, "version": args.version,
            "architecture": "arm64", "files": {}, "links": {}}
sources = [(args.bootstrap, "ProcursusBootstrap"), (args.sileo, "SileoPayload"),
           (args.apt, "APTPayload")]
for source, _ in sources:
    if not source.is_dir():
        parser.error(f"Not a directory: {source}")
    if args.output.resolve().is_relative_to(source.resolve()):
        parser.error("Output must be outside the source directories")
args.output.parent.mkdir(parents=True, exist_ok=True)
temporary = args.output.with_name(args.output.name + ".partial")
try:
    with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=False) as archive:
        for source, component in sources:
            for base, dirs, files in os.walk(source, followlinks=False):
                dirs.sort()
                for name in sorted(dirs + files):
                    path = pathlib.Path(base) / name
                    relative = path.relative_to(source).as_posix()
                    destination = component + "/" + relative
                    mode = path.lstat().st_mode
                    if stat.S_ISLNK(mode):
                        target = os.readlink(path)
                        if target.startswith("/"):
                            logical = target.removeprefix("/var/jb/") if target.startswith("/var/jb/") else target.lstrip("/")
                            target = posixpath.relpath(logical, posixpath.dirname(relative) or ".")
                        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(relative), target))
                        if resolved == ".." or resolved.startswith("../"):
                            raise ValueError(f"Link escapes component: {destination}")
                        manifest["links"][destination] = target
                        if name in dirs:
                            dirs.remove(name)
                    elif stat.S_ISREG(mode):
                        if path.suffix.lower() in (".p12", ".p8", ".mobileprovision"):
                            raise ValueError(f"Credentials must not be packaged: {destination}")
                        if path.stat().st_size > 256 * 1024 * 1024:
                            raise ValueError(f"File exceeds 256 MB: {destination}")
                        manifest["files"][destination] = hashlib.sha256(path.read_bytes()).hexdigest()
                        archive.write(path, destination)
                    elif not stat.S_ISDIR(mode):
                        raise ValueError(f"Special file unsupported: {destination}")
        required = ("ProcursusBootstrap/usr/bin/dpkg", "SileoPayload/Sileo",
                    "SileoPayload/Info.plist", "APTPayload/apt-get")
        for name in required:
            if name not in manifest["files"] and name not in manifest["links"]:
                raise ValueError(f"Required file missing: {name}")
        archive.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    if temporary.stat().st_size > 1024 * 1024 * 1024:
        raise ValueError("ZIP exceeds 1 GB")
    temporary.replace(args.output)
except BaseException:
    temporary.unlink(missing_ok=True)
    raise
print(args.output)
