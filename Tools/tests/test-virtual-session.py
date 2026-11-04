#!/usr/bin/env python3
"""Disposable virtual-session tests. No device, package DB or global hooks involved."""
from pathlib import Path
import argparse
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument("--thread-sanitizer", action="store_true")
options = parser.parse_args()
sanitizer = "-fsanitize=thread" if options.thread_sanitizer else "-fsanitize=address,undefined"
common = ["-Wall", "-Wextra", "-Werror", "-pthread", sanitizer]
with tempfile.TemporaryDirectory(prefix="kagura-virtual-session-") as temporary:
    work = Path(temporary)
    executable = work / "virtual-session"
    subprocess.run([
        "xcrun", "clang", "-std=c11", "-D_DARWIN_C_SOURCE=1", "-g", "-O1",
        *common, "-DKG_VIRTUAL_SESSION_TESTING=1", "-fno-omit-frame-pointer",
        "-I", str(root / "Sources/Guest"),
        str(root / "Sources/Guest/KGVirtualFD.c"),
        str(root / "Sources/Guest/KGVirtualSession.c"),
        str(root / "Tools/tests/virtual-session.c"),
        "-o", str(executable),
    ], check=True, timeout=60)
    # An external watchdog catches pipe hangs even if the tested workers cannot exit.
    subprocess.run([str(executable)], check=True, timeout=120)

    lease_test = work / "execution-lease"
    subprocess.run([
        "xcrun", "clang", "-std=c11", "-g", "-O1", *common,
        "-I", str(root / "Sources/Guest"),
        str(root / "Tools/tests/execution-lease.c"), "-o", str(lease_test),
    ], check=True, timeout=60)
    subprocess.run([str(lease_test)], check=True, timeout=60)

    arguments_test = work / "exec-arguments"
    subprocess.run([
        "xcrun", "clang", "-std=c11", "-g", "-O1", *common,
        "-I", str(root / "Sources/Guest"),
        str(root / "Tools/tests/exec-arguments.c"), "-o", str(arguments_test),
    ], check=True, timeout=60)
    subprocess.run([str(arguments_test)], check=True, timeout=60)

    command_test = work / "virtual-command"
    subprocess.run([
        "xcrun", "clang", "-std=c11", "-D_DARWIN_C_SOURCE=1", "-g", "-O1",
        *common, "-fno-omit-frame-pointer", "-I", str(root / "Sources/Guest"),
        str(root / "Sources/Guest/KGVirtualFD.c"),
        str(root / "Sources/Guest/KGVirtualSession.c"),
        str(root / "Sources/Guest/KGVirtualCommand.c"),
        str(root / "Tools/tests/virtual-command.c"),
        "-o", str(command_test),
    ], check=True, timeout=60)
    subprocess.run([str(command_test)], check=True, timeout=60)

    spawn_test = work / "virtual-spawn"
    subprocess.run([
        "xcrun", "clang", "-std=c11", "-D_DARWIN_C_SOURCE=1", "-g", "-O1",
        *common, "-fno-omit-frame-pointer", "-I", str(root / "Sources/Guest"),
        str(root / "Sources/Guest/KGVirtualFD.c"),
        str(root / "Sources/Guest/KGVirtualSession.c"),
        str(root / "Tools/tests/virtual-spawn.c"),
        "-o", str(spawn_test),
    ], check=True, timeout=60)
    subprocess.run([str(spawn_test)], check=True, timeout=60)
