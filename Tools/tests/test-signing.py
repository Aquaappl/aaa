#!/usr/bin/env python3
"""Use a disposable self-signed fixture, never a developer's key or Keychain."""
import pathlib
import subprocess
import tempfile

root = pathlib.Path(__file__).resolve().parents[2]
build = root / "build" / "signing-tests"
build.mkdir(parents=True, exist_ok=True)
binary = build / "signing-test"
subprocess.run(["clang", "-fobjc-arc", "-g", "-fsanitize=address,undefined", "-Wno-deprecated-declarations",
                "-framework", "Foundation", "-framework", "Security", str(root / "Tools/tests/signing-import.m"),
                str(root / "Sources/KGCSigner.m"), "-o", str(binary)], check=True)
with tempfile.TemporaryDirectory(dir=build) as temporary:
    directory = pathlib.Path(temporary)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=KAGURA Test/OU=TESTTEAM01", "-keyout", str(directory / "key.pem"),
                    "-out", str(directory / "cert.pem")], check=True, capture_output=True)
    subprocess.run(["openssl", "pkcs12", "-export", "-inkey", str(directory / "key.pem"),
                    "-in", str(directory / "cert.pem"), "-out", str(directory / "test.p12"),
                    "-passout", "pass:test-only"], check=True, capture_output=True)
    subprocess.run([str(binary), str(directory / "test.p12")], check=True, timeout=30)
