#!/usr/bin/env python3
"""Signer tests. Everything is disposable: throwaway keys, throwaway Mach-O fixtures,
no developer key, Keychain entry or personal certificate is ever touched.

What this exercises (and what it does not):
  * page-integrity verifier on an ad-hoc codesign fixture, hand-built CodeDirectories
    with several page-size exponents, and tampered / truncated / malformed inputs;
  * KGCSigner signing with a disposable CA-issued identity, then an out-of-process
    OpenSSL check that the CMS signature verifies and names the imported signer.
  NOT covered: Apple trust evaluation or kernel/AMFI acceptance (needs a real Apple
  certificate and a device)."""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

root = pathlib.Path(__file__).resolve().parents[2]
build = root / "build" / "signing-tests"
build.mkdir(parents=True, exist_ok=True)
sources = [str(root / "Sources/Signing/KGCSigner.m")]
guest_sources = sources + [str(root / "Sources/Signing/KGGuestSigning.m")]
includes = []
for d in ['App', 'Guest', 'CoverSheet', 'Poster', 'Signing', 'Environment', 'Home', 'Runtime', 'Tweaks', 'BindFS', 'LC']:
    includes += ["-I", str(root / "Sources" / d)]
cflags = ["clang", "-fobjc-arc", "-g", "-fsanitize=address,undefined", "-Wno-deprecated-declarations",
          "-framework", "Foundation", "-framework", "Security", *includes]


def run(*args, **kw):
    return subprocess.run([str(a) for a in args], check=True, **kw)


import_test = build / "signing-test"
integrity_test = build / "signing-integrity"
run(*cflags, root / "Tools/tests/signing-import.m", *sources, "-o", import_test)
run(*cflags, root / "Tools/tests/signing-integrity.m", *sources, "-o", integrity_test)
chain_test = build / "chain-completion"
run(*cflags, root / "Tools/tests/chain-completion.m", *sources, "-o", chain_test)
guest_test = build / "guest-signing"
run(*cflags, root / "Tools/tests/guest-signing.m", *guest_sources, "-o", guest_test)
preparation_test = build / "guest-preparation"
run(*cflags, root / "Tools/tests/guest-preparation.m", *guest_sources, "-o", preparation_test)
describe_test = build / "p12-describe"
describe_flags = ["clang", "-fobjc-arc", "-g", "-fsanitize=address,undefined",
                  "-Wno-deprecated-declarations", "-framework", "Foundation", *includes]
run(*describe_flags, root / "Tools/tests/p12-describe.m", str(root / "Sources/Signing/KGP12Legacy.m"),
    "-o", describe_test)


def describe(path):
    return json.loads(run(describe_test, path, capture_output=True, text=True).stdout)

with tempfile.TemporaryDirectory(dir=build) as temporary:
    d = pathlib.Path(temporary)
    preparation_work = d / "preparation"
    preparation_work.mkdir()
    run(preparation_test, preparation_work, timeout=60)

    # --- legacy import test: self-signed identity
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=KAGURA Test/OU=TESTTEAM01", "-keyout", d / "key.pem", "-out", d / "cert.pem",
        capture_output=True)
    run("openssl", "pkcs12", "-export", "-inkey", d / "key.pem", "-in", d / "cert.pem",
        "-out", d / "test.p12", "-passout", "pass:test-only", capture_output=True)
    run(import_test, d / "test.p12", timeout=60)
    modern = describe(d / "test.p12")
    assert modern["container"] == "pkcs12" and modern["pbe"].startswith("pbes2_"), modern
    run("openssl", "pkcs12", "-export", "-legacy", "-inkey", d / "key.pem", "-in", d / "cert.pem",
        "-out", d / "legacy.p12", "-passout", "pass:test-only", capture_output=True)
    legacy = describe(d / "legacy.p12")
    assert legacy["container"] == "pkcs12" and legacy["pbe"].startswith("legacy_"), legacy
    run("openssl", "pkcs12", "-export", "-inkey", d / "key.pem", "-in", d / "cert.pem",
        "-keypbe", "AES-192-CBC", "-certpbe", "AES-192-CBC",
        "-out", d / "aes192.p12", "-passout", "pass:test-only", capture_output=True)
    aes192 = describe(d / "aes192.p12")
    assert aes192["container"] == "pkcs12" and aes192["pbe"] == "pbes2_aes192", aes192
    run("openssl", "pkcs12", "-export", "-inkey", d / "key.pem", "-in", d / "cert.pem",
        "-keypbe", "NONE", "-certpbe", "NONE",
        "-out", d / "plain.p12", "-passout", "pass:test-only", capture_output=True)
    plain = describe(d / "plain.p12")
    assert plain["container"] == "pkcs12" and plain["pbe"] == "none" and plain["key"] == "present", plain
    run("openssl", "pkcs12", "-export", "-nokeys", "-in", d / "cert.pem",
        "-out", d / "certonly.p12", "-passout", "pass:test-only", capture_output=True)
    certonly = describe(d / "certonly.p12")
    assert certonly["container"] == "pkcs12" and certonly["bags"] == "none", certonly
    run("openssl", "pkcs12", "-export", "-inkey", d / "key.pem", "-in", d / "cert.pem",
        "-provider", "legacy", "-provider", "default", "-keypbe", "RC4", "-certpbe", "RC4",
        "-out", d / "rc4.p12", "-passout", "pass:test-only", capture_output=True)
    rc4 = describe(d / "rc4.p12")
    assert rc4["container"] == "pkcs12" and rc4["pbe"] == "pbes2_rc4", rc4
    pem = describe(d / "cert.pem")
    assert pem["container"] == "pem" and pem["pbe"] == "unknown", pem
    run("openssl", "x509", "-in", d / "cert.pem", "-outform", "DER", "-out", d / "cert.der", capture_output=True)
    der = describe(d / "cert.der")
    assert der["container"] == "der" and der["pbe"] == "unknown", der
    print("PASS: p12 format description (PBES2 AES/RC4, PBES1, none, cert-only, PEM, DER)", flush=True)

    # --- CA-issued identity so the CMS certificate list has more than one entry
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=KAGURA Test CA", "-keyout", d / "ca.key", "-out", d / "ca.pem", capture_output=True)
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=KAGURA Test Leaf/OU=TESTTEAM01",
        "-keyout", d / "leaf.key", "-out", d / "leaf.csr", capture_output=True)
    run("openssl", "x509", "-req", "-in", d / "leaf.csr", "-CA", d / "ca.pem", "-CAkey", d / "ca.key",
        "-CAcreateserial", "-days", "2", "-out", d / "leaf.pem", capture_output=True)
    run("openssl", "pkcs12", "-export", "-inkey", d / "leaf.key", "-in", d / "leaf.pem",
        "-certfile", d / "ca.pem", "-out", d / "chain.p12", "-passout", "pass:test-only", capture_output=True)

    # second CA-issued identity with a different team (identity-change scenarios)
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=KAGURA Test Leaf B/OU=TESTTEAM02",
        "-keyout", d / "leafb.key", "-out", d / "leafb.csr", capture_output=True)
    run("openssl", "x509", "-req", "-in", d / "leafb.csr", "-CA", d / "ca.pem", "-CAkey", d / "ca.key",
        "-CAcreateserial", "-days", "2", "-out", d / "leafb.pem", capture_output=True)
    run("openssl", "pkcs12", "-export", "-inkey", d / "leafb.key", "-in", d / "leafb.pem",
        "-certfile", d / "ca.pem", "-out", d / "chainb.p12", "-passout", "pass:test-only", capture_output=True)

    # --- chain completion: leaf signed by the disposable CA, an unrelated CA, a self-signed leaf
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=KAGURA Other CA", "-keyout", d / "other.key", "-out", d / "other.pem", capture_output=True)
    fixtures = {}
    for label in ("leaf", "ca", "other", "cert"):
        src = {"leaf": "leaf.pem", "ca": "ca.pem", "other": "other.pem", "cert": "cert.pem"}[label]
        fixtures[label] = d / f"{label}.der"
        run("openssl", "x509", "-in", d / src, "-outform", "DER", "-out", fixtures[label], capture_output=True)
    run(chain_test, fixtures["leaf"], fixtures["ca"], fixtures["other"], fixtures["cert"], timeout=60)

    # --- Mach-O fixtures: spans several 4K/16K pages
    (d / "fixture.c").write_text(
        "static char pad[70000] = {1, 2, 3};\n"
        "int main(int c, char **v) { return pad[c % 3]; }\n")
    run("clang", "-arch", "arm64", "-O0", "-Wl,-no_adhoc_codesign", d / "fixture.c", "-o", d / "unsigned.bin")
    shutil.copy(d / "unsigned.bin", d / "adhoc.bin")
    run("codesign", "--force", "-s", "-", d / "adhoc.bin", capture_output=True)

    work = d / "work"
    work.mkdir()
    run(integrity_test, d / "chain.p12", d / "adhoc.bin", d / "unsigned.bin", work, timeout=300)
    guest_work = d / "guest"
    guest_work.mkdir()
    run(guest_test, d / "chain.p12", d / "chainb.p12", d / "adhoc.bin", d / "unsigned.bin", guest_work, timeout=300)

    # --- out-of-process CMS verification of what KGCSigner emitted
    openssl_cms = subprocess.run(["openssl", "cms", "-help"], capture_output=True, text=True)
    if "-verify" not in (openssl_cms.stdout + openssl_cms.stderr):
        print("SKIP: openssl lacks cms; CMS signature not independently verified")
        sys.exit(0)
    leaf_der = subprocess.run(["openssl", "x509", "-in", d / "leaf.pem", "-outform", "DER"],
                              check=True, capture_output=True).stdout
    for name in ("adhoc", "unsigned"):
        r = subprocess.run(["openssl", "cms", "-verify", "-inform", "DER", "-in", work / f"{name}.cms",
                            "-content", work / f"{name}.cd", "-binary", "-noverify",
                            "-signer", work / f"{name}.signer.pem", "-certsout", work / f"{name}.certs.pem",
                            "-out", "/dev/null"], capture_output=True, text=True)
        assert r.returncode == 0, f"{name}: openssl cms -verify failed: {r.stderr}"
        signer_der = subprocess.run(["openssl", "x509", "-in", work / f"{name}.signer.pem", "-outform", "DER"],
                                    check=True, capture_output=True).stdout
        assert signer_der == leaf_der, f"{name}: CMS signer is not the imported leaf certificate"
        certs = (work / f"{name}.certs.pem").read_text().count("BEGIN CERTIFICATE")
        print(f"{name}: CMS signature verifies against imported leaf; {certs} certificate(s) embedded")

        # a flipped CodeDirectory byte must break the CMS messageDigest check
        cd = bytearray((work / f"{name}.cd").read_bytes())
        cd[-1] ^= 1
        (work / f"{name}.bad.cd").write_bytes(bytes(cd))
        r = subprocess.run(["openssl", "cms", "-verify", "-inform", "DER", "-in", work / f"{name}.cms",
                            "-content", work / f"{name}.bad.cd", "-binary", "-noverify", "-out", "/dev/null"],
                           capture_output=True, text=True)
        assert r.returncode != 0, f"{name}: CMS accepted a modified CodeDirectory"
    print("PASS: CMS verified out of process (signature + signer identity only; no trust evaluation)")

# --- wiring (static): the gate must run before the guest runtime on every route. The
# behaviour itself is covered by guest-signing.m; these only pin the call order.
appex = (root / "LiveProcess/main.m").read_text()
gate = appex.index("KGFinalizeGuestSignatures(appPath, appName, appInfo")
assert gate < appex.index("int guestResult = LiveContainerMain"), "signature gate must precede LiveContainerMain"
assert "KGPostStageState(3ULL);\n                return 1;" in appex, "gate failure must abort, not fall through"
boot = (root / "Sources/LC/LCBootstrap.m").read_text()
assert boot.index("KGFinalizeStagedGuest(appPath, appsDir, appNameStr") < boot.index("invokeAppMain(appNameStr, uuid, argc, argv)"), \
    "in-process route must gate before invokeAppMain"
assert "staged re-sign failed" not in boot, "the dpkg branch must not log-and-continue after a signing failure"
mainsrc = (root / "Sources/App/main.m").read_text()
assert "signMachOFilesAt" not in mainsrc, "launch must not re-sign staged guests; the appex gate does that before dlopen"
store = (root / "Sources/Environment/KGEnvironmentStore.m").read_text()
assert store.count("identifier:KGLoadingProcessIdentifier() error:") == 2, "host signing must use the loading process's identifier"
assert 'password"] dynamicRequirements:YES' not in store, "host signing must not derive a guest identifier"
print("PASS: signature gate wired before the guest runtime on both routes")
