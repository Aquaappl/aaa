#!/usr/bin/env python3
"""Exercise the actual SSH input adapter without UIKit, SSH auth or a device."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory(prefix="kagura-ssh-input-") as temporary:
    executable = Path(temporary) / "ssh-input"
    subprocess.run([
        "xcrun", "swiftc", "-swift-version", "5", "-warnings-as-errors", "-parse-as-library",
        str(root / "Sources/App/KGSSHInputWriter.swift"),
        str(root / "Tools/tests/ssh-input.swift"), "-o", str(executable),
    ], check=True, timeout=60)
    subprocess.run([str(executable)], check=True, timeout=30)
