#!/usr/bin/env python3
"""Exercise the production ZIP reader + manifest validator on macOS, with sanitizers."""
import hashlib
import json
import pathlib
import plistlib
import subprocess
import tempfile
import zipfile

root = pathlib.Path(__file__).resolve().parents[2]
build = root / "build" / "firmware-tests"
build.mkdir(parents=True, exist_ok=True)
includes = []
for d in ['App', 'Guest', 'CoverSheet', 'Poster', 'Signing', 'Environment', 'Home', 'Runtime', 'Tweaks', 'BindFS', 'LC']:
    includes += ["-I", str(root / "Sources" / d)]
binary = build / "firmware-test"
subprocess.run(["clang", "-fobjc-arc", "-g", "-fsanitize=address,undefined",
                "-Wno-deprecated-declarations", "-framework", "Foundation", "-framework", "Security", "-lz", *includes,
                str(root / "Tools/tests/firmware-import.m"), str(root / "Sources/Environment/KGFirmwareArchive.m"),
                str(root / "Sources/Environment/KGEnvironmentStore.m"), str(root / "Sources/Signing/KGCSigner.m"),
                str(root / "Sources/Signing/KGP12Legacy.m"),
                str(root / "Sources/Environment/KGDpkgDatabase.m"),
                str(root / "Sources/Environment/KGSetupRunner.m"), str(root / "Tools/minish/minish.c"), "-o", str(binary)], check=True)

download_test = build / "firmware-download"
subprocess.run(["clang", "-fobjc-arc", "-g", "-fsanitize=address,undefined",
                "-Wno-deprecated-declarations", "-framework", "Foundation", *includes,
                str(root / "Tools/tests/firmware-download.m"),
                str(root / "Sources/Environment/KGFirmwareDownload.m"),
                "-o", str(download_test)], check=True)
subprocess.run([str(download_test)], check=True)

files = {"ProcursusBootstrap/usr/bin/dpkg": b"test-dpkg", "SileoPayload/Sileo": b"test-sileo",
         "SileoPayload/Info.plist": plistlib.dumps({"CFBundleExecutable": "Sileo"}),
         "APTPayload/apt-get": b"test-apt"}
def manifest():
    return {"format": "kagura-firmware", "formatVersion": 1, "version": "test", "architecture": "arm64",
            "files": {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}, "links": {}}

count = 0
def check(name, expected, extra=(), alter=None, compression=zipfile.ZIP_DEFLATED, alias=False):
    global count
    with tempfile.TemporaryDirectory(prefix=name + "-", dir=build) as scratch:
        scratch = pathlib.Path(scratch)
        info = manifest()
        if alter:
            alter(info)
        archive = scratch / "test.zip"
        with zipfile.ZipFile(archive, "w", compression=compression) as zip:
            for path, data in files.items():
                zip.writestr(path, data)
            for path, data in extra:
                zip.writestr(path, data)
            zip.writestr("manifest.json", json.dumps(info))
        destination = scratch / "expanded"
        if alias:
            (scratch / "physical").mkdir()
            (scratch / "alias").symlink_to(scratch / "physical", target_is_directory=True)
            destination = scratch / "alias" / "expanded"
        try:
            process = subprocess.Popen([str(binary), str(archive), str(destination)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = process.communicate(timeout=15)
            result = subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr)
        except subprocess.TimeoutExpired as exc:
            subprocess.run(["sample", str(process.pid), "1", "-file", str(build / "hang.txt")], capture_output=True)
            process.kill()
            print(process.communicate()[1], flush=True)
            raise
        assert result.returncode == (0 if expected else 1), (name, result.returncode, result.stderr)
        assert not (scratch / "escaped").exists()
        count += 1
        print(f"PASS: {name}", flush=True)

check("valid-deflate", True)
check("aliased-container-root", True, alias=True)
check("aliased-undeclared", False, [("unexpected", b"bad")], alias=True)
check("valid-stored", True, compression=zipfile.ZIP_STORED)
check("parent-traversal", False, [("../escaped", b"bad")])
check("absolute-path", False, [("/escaped", b"bad")])
check("dot-path", False, [("ProcursusBootstrap/./escaped", b"bad")])
check("backslash", False, [("..\\escaped", b"bad")])
check("undeclared", False, [("unexpected", b"bad")])
check("case-collision", False, [("sileopayload/sileo", b"bad")])
check("bad-hash", False, alter=lambda m: m["files"].update({"SileoPayload/Sileo": "0" * 64}))
check("bad-version", False, alter=lambda m: m.update(formatVersion=2))
check("wrong-architecture", False, alter=lambda m: m.update(architecture="x86_64"))
check("future-version", False, alter=lambda m: m.update(minimumKaguraVersion="9999.0"))
check("wrong-type", False, alter=lambda m: m.update(files=[]))
check("valid-link", True, alter=lambda m: m["links"].update({"ProcursusBootstrap/usr/bin/pkg": "dpkg"}))
check("escaping-link", False, alter=lambda m: m["links"].update({"ProcursusBootstrap/link": "../../escaped"}))
check("cyclic-link", False, alter=lambda m: m["links"].update({"ProcursusBootstrap/a": "b", "ProcursusBootstrap/b": "a"}))
check("link-parent", False, alter=lambda m: m["links"].update({"ProcursusBootstrap/usr": "usr/bin", "ProcursusBootstrap/usr/child": "dpkg"}))
print(f"PASS: {count} firmware ZIP / manifest cases")

with tempfile.TemporaryDirectory(prefix="uninstall-", dir=build) as temporary:
    home = pathlib.Path(temporary)
    store = home / "Library/Application Support/KAGURA"
    release = store / "Firmware/test-release"
    release.mkdir(parents=True)
    payload = release / "tool"
    payload.write_bytes(b"firmware")
    active = store / "active.json"
    active.write_text('{"release":"test-release"}')
    bindfs = home / "Documents/bindfs/var/jb"
    bindfs.mkdir(parents=True)
    (bindfs / "tool").symlink_to(payload)
    (bindfs / "stale-tool").symlink_to(release / "missing")
    (bindfs / ".sbh-bindfs-bundle.txt").write_text("old marker")
    (bindfs / "package-state").write_bytes(b"keep me")
    (bindfs / "unrelated-link").symlink_to(bindfs / "package-state")
    data = home / "Documents/Data/Application/Test/Documents"
    data.mkdir(parents=True)
    (data / "user.txt").write_bytes(b"guest data")
    (home / "Documents/Applications/Sileo.app").mkdir(parents=True)
    (home / "Documents/aptpayload").mkdir()
    (home / "Documents/.aptpayload.stamp").write_text("old")
    (home / "Library/Caches/Sileo").mkdir(parents=True)
    (home / "Library/Sileo/Database").mkdir(parents=True)
    (store / "Staging/partial").mkdir(parents=True)
    signing_fixture = home / "signing-keychain-fixture"
    signing_fixture.write_bytes(b"must remain untouched")
    original_zip = home / "Documents/original-firmware.zip"
    original_zip.write_bytes(b"user supplied input, not environment data")
    result = subprocess.run([str(binary), "--uninstall", str(store), str(home)], capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert not active.exists() and not release.parent.exists()
    assert not (home / "Documents/bindfs").exists()
    for relative in ("Documents/Applications", "Documents/Data", "Documents/aptpayload",
                     "Documents/.aptpayload.stamp", "Library/Caches", "Library/Sileo"):
        assert not (home / relative).exists(), relative
    assert not (store / "Staging").exists()
    assert signing_fixture.read_bytes() == b"must remain untouched"
    assert original_zip.exists()
    subprocess.run([str(binary), "--uninstall", str(store), str(home)], check=True, timeout=15)
print("PASS: uninstall deletes runtime, guests, package state and caches; leaves signing storage and user input files untouched; repeat-safe")

with tempfile.TemporaryDirectory(prefix="repositories-", dir=build) as temporary:
    home = pathlib.Path(temporary)
    store = home / "Library/Application Support/KAGURA"
    sources = home / "Documents/bindfs/var/jb/etc/apt/sources.list.d"
    sources.mkdir(parents=True)
    existing = sources / "user.list"
    existing.write_text("deb https://repo.chariz.com/ ./\n")
    command = [str(binary), "--seed-repositories", str(store), str(home)]
    subprocess.run(command, check=True, timeout=15)
    assert not (sources / "kagura-chariz.sources").exists()
    havoc = sources / "kagura-havoc.sources"
    assert havoc.read_text() == "Types: deb\nURIs: https://havoc.app/\nSuites: ./\n"
    assert existing.read_text() == "deb https://repo.chariz.com/ ./\n"
    havoc.unlink()  # respect a user's later removal
    subprocess.run(command, check=True, timeout=15)
    assert not havoc.exists()
    subprocess.run([str(binary), "--uninstall", str(store), str(home)], check=True, timeout=15)
    assert not (store / "default-repositories-v1").exists()
    subprocess.run(command, check=True, timeout=15)
    assert (sources / "kagura-chariz.sources").exists() and havoc.exists()
    # A Sileo-managed source for the same host must suppress KAGURA's duplicate.
    sileo = sources / "sileo.sources"
    sileo.write_text("Types: deb\nURIs: https://repo.chariz.com/\nSuites: ./\nComponents:\n")
    subprocess.run(command, check=True, timeout=15)
    assert not (sources / "kagura-chariz.sources").exists()
    assert sileo.read_text() == "Types: deb\nURIs: https://repo.chariz.com/\nSuites: ./\nComponents:\n"
print("PASS: default repositories, deduplication, user removal, fresh environment reseed")

with tempfile.TemporaryDirectory(prefix="setup with spaces-", dir=build) as temporary:
    home = pathlib.Path(temporary)
    store = home / "Library/Application Support/KAGURA"
    bootstrap = store / "Firmware/test-release/ProcursusBootstrap"
    (bootstrap / "var/lib/dpkg").mkdir(parents=True)
    initial_status = b"Package: bootstrap-test\nStatus: install ok installed\nVersion: 1.0\nArchitecture: iphoneos-arm64\n\n"
    (bootstrap / "var/lib/dpkg/status").write_bytes(initial_status)
    script = root / "Resources/Setup/setup.sh"
    command = [str(binary), "--setup", "test-release", str(store), str(home), str(script)]
    first_setup = subprocess.run(command, capture_output=True, timeout=30)
    if first_setup.returncode:
        print(first_setup.stderr.decode(errors="replace"), flush=True)
        print((store / "setup.log").read_text(), flush=True)
    assert first_setup.returncode == 0
    bindfs = home / "Documents/bindfs"
    prefix = bindfs / "var/jb"
    for directory in ("etc/apt/apt.conf.d", "etc/apt/trusted.gpg.d", "var/lib/apt/lists/partial",
                      "var/cache/apt/archives/partial", "var/lib/dpkg/updates", "usr/share/keyrings"):
        assert (prefix / directory).is_dir(), directory
    assert (prefix / "tmp").stat().st_mode & 0o7777 == 0o1777
    status_after = (prefix / "var/lib/dpkg/status").read_bytes()
    assert initial_status in status_after
    assert b"Package: firmware\n" in status_after
    assert b"Package: org.coolstar.sileo\n" in status_after
    assert b"Package: mobilesubstrate\n" in status_after
    assert b"Package: kagura-ellekit\n" in status_after
    assert b"Provides: ellekit (= 0.3)\n" in status_after

    # Runtime capabilities: exact stanzas for an existing install, other packages
    # untouched, stable when repeated, CPU claim only on arm64e, no edit while dpkg is mid-transaction.
    capability = pathlib.Path(tempfile.mkdtemp(dir=build))
    cap_dpkg = capability / "var/lib/dpkg"
    (cap_dpkg / "updates").mkdir(parents=True)
    user_stanza = b"Package: user-tweak\nStatus: install ok unpacked\nVersion: 1\nDepends: ellekit\n\n"
    (cap_dpkg / "status").write_bytes(user_stanza)
    def capabilities(cpu):
        subprocess.run([str(binary), "--capabilities", str(capability), cpu], check=True, timeout=15)
        return (cap_dpkg / "status").read_bytes()
    (cap_dpkg / "updates/0001").write_bytes(b"journal")
    assert capabilities("arm64e") == user_stanza
    (cap_dpkg / "updates/0001").unlink()
    first = capabilities("arm64e")
    assert first.startswith(user_stanza)
    assert b"Provides: ellekit (= 0.3)\n" in first and b"Provides: cy+cpu.arm64e\n" in first
    assert (cap_dpkg / "info/kagura-cpu-arm64e.list").is_file()
    assert capabilities("arm64e") == first
    downgraded = capabilities("arm64")
    assert user_stanza in downgraded and b"Package: kagura-ellekit\n" in downgraded
    assert b"cy+cpu.arm64e" not in downgraded
    assert not (cap_dpkg / "info/kagura-cpu-arm64e.list").exists()
    assert (prefix / "etc/apt/apt.conf.d/00-kagura.conf").is_file()
    assert (prefix / "etc/apt/sources.list.d/kagura-chariz.sources").is_file()
    assert (prefix / "etc/apt/sources.list.d/kagura-havoc.sources").is_file()
    assert json.loads((bindfs / ".kagura-runtime.json").read_text())["release"] == "test-release"
    assert json.loads((bindfs / ".kagura-runtime.json").read_text())["setupVersion"] == 2
    assert (prefix / "Library/dpkg").is_symlink()
    assert (prefix / "Library/dpkg/status").samefile(prefix / "var/lib/dpkg/status")
    assert json.loads((store / "active.json").read_text())["release"] == "test-release"
    assert "shell phase complete" in (store / "setup.log").read_text()
    # Repair must preserve the actual dpkg database and user changes.
    modified = initial_status + b"# user state\n"
    (prefix / "var/lib/dpkg/status").write_bytes(modified)
    (prefix / "etc/apt/sources.list.d/kagura-havoc.sources").unlink()
    subprocess.run(command, check=True, timeout=30)
    assert modified in (prefix / "var/lib/dpkg/status").read_bytes()
    assert not (prefix / "etc/apt/sources.list.d/kagura-havoc.sources").exists()
    previous_selection = (store / "active.json").read_bytes()
    # The script operates on a candidate copy. Even a script that mutates that
    # copy before failing must not change the live runtime or package database.
    live_marker = prefix / "etc/kagura-rollback-test"
    live_marker.write_text("original\n")
    status_before_failure = (prefix / "var/lib/dpkg/status").read_bytes()
    broken_script = home / "failure.sh"
    broken_script.write_text('echo changed > "$1/etc/kagura-rollback-test"\nexit 23\n')
    failed = subprocess.run(command[:-1] + [str(broken_script)], capture_output=True, timeout=30)
    assert failed.returncode == 1 and b"exit 23" in failed.stderr, failed.stderr
    assert (store / "active.json").read_bytes() == previous_selection
    assert live_marker.read_text() == "original\n"
    assert (prefix / "var/lib/dpkg/status").read_bytes() == status_before_failure
    assert (prefix / "Library/dpkg").is_symlink()
    assert (prefix / "Library/dpkg/status").samefile(prefix / "var/lib/dpkg/status")
    # Merely returning success must not bypass native checks.
    lying_script = home / "no-op.sh"
    lying_script.write_text("exit 0\n")
    (prefix / "var/cache/apt/archives/partial").rmdir()
    failed = subprocess.run(command[:-1] + [str(lying_script)], capture_output=True, timeout=30)
    assert failed.returncode == 1, failed.stderr
    assert not (prefix / "var/cache/apt/archives/partial").exists()
    assert (store / "active.json").read_bytes() == previous_selection
print("PASS: real setup.sh on minish; directory/config/default repo installation; preserved state; failed/no-op setup rejected before activation")

with tempfile.TemporaryDirectory(prefix="dpkg-alias-", dir=build) as temporary:
    prefix = pathlib.Path(temporary)
    canonical = prefix / "var/lib/dpkg"
    legacy = prefix / "Library/dpkg"
    for directory in (canonical, legacy):
        (directory / "info").mkdir(parents=True)
        (directory / "status").write_bytes(b"Package: first\nStatus: install ok installed\n\n")
    (legacy / "info/first.list").write_text("/var/jb/example\n")
    command = [str(binary), "--unify-dpkg", str(prefix)]
    subprocess.run(command, check=True, timeout=15)
    assert legacy.is_symlink() and legacy.samefile(canonical)
    assert (canonical / "info/first.list").is_file()
    # dpkg replaces status atomically; a file copy or hard link would go stale.
    replacement = canonical / "status-new"
    replacement.write_bytes(b"Package: second\nStatus: install ok installed\n\n")
    replacement.replace(canonical / "status")
    assert (legacy / "status").read_bytes() == (canonical / "status").read_bytes()
    (legacy / "info/second.list").write_text("/var/jb/second\n")
    assert (canonical / "info/second.list").read_text() == "/var/jb/second\n"
    subprocess.run(command, check=True, timeout=15)
print("PASS: shared dpkg status/info; atomic status replacement visible to Sileo; repeat-safe")

with tempfile.TemporaryDirectory(prefix="dpkg-conflict-", dir=build) as temporary:
    prefix = pathlib.Path(temporary)
    canonical = prefix / "var/lib/dpkg"
    legacy = prefix / "Library/dpkg"
    canonical.mkdir(parents=True)
    legacy.mkdir(parents=True)
    (canonical / "status").write_bytes(b"canonical state\n")
    (legacy / "status").write_bytes(b"different legacy state\n")
    result = subprocess.run([str(binary), "--unify-dpkg", str(prefix)], capture_output=True, timeout=15)
    assert result.returncode == 1 and b"Conflicting dpkg data" in result.stderr
    assert (canonical / "status").read_bytes() == b"canonical state\n"
    assert (legacy / "status").read_bytes() == b"different legacy state\n"
    assert not legacy.is_symlink()
print("PASS: divergent package databases rejected without discarding either status")
