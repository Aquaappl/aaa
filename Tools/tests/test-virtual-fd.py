#!/usr/bin/env python3
"""Disposable virtual I/O tests. No device, package DB or global hooks involved."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory(prefix="kagura-virtual-fd-") as temporary:
    work = Path(temporary)
    executable = work / "virtual-fd"
    subprocess.run([
        "xcrun", "clang", "-std=c11", "-D_DARWIN_C_SOURCE=1", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-pthread", "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer", "-I", str(root / "Sources/Guest"),
        str(root / "Sources/Guest/KGVirtualFD.c"), str(root / "Tools/tests/virtual-fd.c"),
        "-o", str(executable),
    ], check=True, timeout=60)
    # An external watchdog catches pipe hangs even if the tested workers cannot exit.
    subprocess.run([str(executable), str(work / "fixture")], check=True, timeout=60)
