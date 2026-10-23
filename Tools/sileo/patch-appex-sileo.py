#!/usr/bin/env python3
"""Persist the appex runtime fixes and opt-in real installation test in Sileo."""
from pathlib import Path
import re
import subprocess
import sys

source = Path(sys.argv[1]).resolve()
patches = Path(__file__).resolve().parent / "patches"
command_paths = source / "Sileo/Backend/Root Wrapper/CommandPaths.swift"
text = command_paths.read_text()
if 'environment["KAGURA_DPKG_DIR"]' not in text:
    replacement = '''    static var dpkgDir: URL = {
        // Foundation bypasses the virtual /var/jb hooks. Use the live canonical
        // database exported by LiveProcess, with its bundle snapshot as fallback.
        if let override = ProcessInfo.processInfo.environment["KAGURA_DPKG_DIR"],
           !override.isEmpty,
           FileManager.default.isReadableFile(atPath: override + "/status") {
            return URL(fileURLWithPath: override)
        }
        return Bundle.main.bundleURL
    }()'''
    text, count = re.subn(r"    static var dpkgDir: URL = \{.*?^    \}\(\)", replacement, text,
                          flags=re.M | re.S)
    if count != 1:
        raise SystemExit("Unknown CommandPath.dpkgDir source; refusing to overwrite")
    command_paths.write_text(text)

for name in ("kagura-appex-dpkg-path.patch", "kagura-apt-spawn-failure.patch", "kagura-real-install-probe.patch"):
    patch = patches / name
    data = patch.read_bytes()
    command = ["patch", "--batch", "-p1", "-d", str(source)]
    # BSD patch truncates an unquoted header at spaces. Single-file patches
    # explicitly name their target so Root Wrapper/APT Wrapper stay intact.
    single_files = {
        "kagura-appex-dpkg-path.patch": "Sileo/Backend/Root Wrapper/Bootstrap.swift",
        "kagura-apt-spawn-failure.patch": "Sileo/Backend/APT Wrapper/APTWrapper.swift",
    }
    if name in single_files:
        command.append(str(source / single_files[name]))
    forward = subprocess.run(command + ["--forward", "--dry-run"], input=data, capture_output=True)
    if forward.returncode == 0:
        subprocess.run(command + ["--forward"], input=data, check=True)
    else:
        reverse = subprocess.run(command + ["--reverse", "--dry-run"], input=data, capture_output=True)
        if reverse.returncode:
            raise SystemExit(f"Patch does not match {name}: {forward.stdout.decode()} {forward.stderr.decode()}")
        print("already applied:", name)
