#!/usr/bin/env python3
"""Package-manager stability contracts.

These are source-level checks for the two regressions that made dpkg installs
unreliable on device: missing bindfs hooks for the calls dpkg/tar use, and
maintainer scripts being rewritten in place. Behaviour that needs a device is
covered by the package probes; this file catches the contract drifting.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINDFS = (ROOT / "Sources/BindFS/KGBindFS.m").read_text()
EXEC = (ROOT / "Sources/Guest/KGExecBridge.m").read_text()
PKG = (ROOT / "Sources/Package/KGPackageProcess.m").read_text()
APPEX = (ROOT / "LiveProcess/main.m").read_text()


class BindFSContracts(unittest.TestCase):
    def test_dpkg_critical_paths_are_hooked(self):
        for hook in (
            "h_openat", "h_fstatat", "h_faccessat", "h_mkdirat", "h_unlinkat",
            "h_renameat", "h_readlinkat", "h_realpath", "h_symlink", "h_link",
            "h_utimensat", "h_chmod", "h_fchmod",
            "h_chown", "h_lchown", "h_fchownat", "h_fchmodat",
            "h_linkat", "h_symlinkat", "h_getattrlist",
            "h_renameatx_np", "h_copyfile", "h_clonefile",
            "h_mkfifo", "h_mknod", "h_truncate",
        ):
            self.assertIn(hook, BINDFS, hook)

    def test_dpkg_critical_hooks_are_rebound(self):
        for symbol in (
            "chown", "lchown", "fchownat", "fchmodat", "linkat", "symlinkat",
            "getattrlist", "renameatx_np", "copyfile", "clonefile",
            "mkfifo", "mknod", "truncate",
        ):
            self.assertIn(f'o_{symbol.replace("at", "at")} = sbh_real_fn("{symbol}")',
                          BINDFS, symbol)


class PackageProcessContracts(unittest.TestCase):
    def test_host_and_appex_share_an_app_group(self):
        group = (ROOT / "Sources/Package/KGPackageGroup.h").read_text()
        self.assertIn("group.jp.amania.kagura", group)
        for path in ("entitlements_device.plist", "LiveProcess/LiveProcess.entitlements"):
            self.assertIn("com.apple.security.application-groups", (ROOT / path).read_text(), path)
            self.assertIn("group.jp.amania.kagura", (ROOT / path).read_text(), path)
        self.assertIn("KGPackageGroupURL", PKG)
        self.assertIn("packageRoot", PKG)

    def test_host_launches_the_extension_instead_of_dlopen(self):
        self.assertIn("NSExtension", PKG)
        self.assertIn("packageCommand", PKG)
        self.assertIn("packageStatusPath", PKG)
        self.assertNotIn("dlopen", PKG)
        self.assertNotIn("KGExecBridgeRunCaptured", PKG)
        self.assertIn("KAGURA_PKG_TIMEOUT", PKG)
        self.assertIn("Timed out", PKG)

    def test_appex_runs_the_package_command(self):
        self.assertIn("KGRunPackageCommand", APPEX)
        self.assertIn("packageCommand", APPEX)
        self.assertIn("KGExecBridgeRunCaptured", APPEX)
        self.assertIn("packageStatusPath", APPEX)
        self.assertIn("KGWritePackageStatus", APPEX)
        # Status is written through a descriptor opened once before bindfs starts,
        # so the appex does not depend on the shared container staying writable.
        self.assertIn("KGWritePackageFD", APPEX)
        self.assertIn("KGWritePackageFD(statusFD, @\"RUNNING\")", APPEX)
        self.assertIn("KGWritePackageFD(statusFD, @\"BINDFS\")", APPEX)
        self.assertIn("KGWritePackageFD(statusFD, @\"APT\")", APPEX)
        # A final non-zero status is still a result, not a timeout.
        self.assertIn("gotFinal", PKG)


class AptInstallContracts(unittest.TestCase):
    def test_apt_archives_are_prefetched_from_the_same_lists(self):
        # Sileo runs apt with --no-download after its own downloader. When that
        # downloader skipped or version-mismatched a dependency, apt must find the
        # exact archive in its cache. Prefetch from the apt lists apt resolves.
        self.assertIn("ebPrefetchAptArchives", EXEC)
        self.assertIn("var/jb/var/lib/apt/lists", EXEC)
        self.assertIn("var/jb/var/cache/apt/archives", EXEC)
        self.assertNotIn("removed apt --no-download", EXEC)


class MaintainerScriptContracts(unittest.TestCase):
    def test_scripts_are_wrapped_not_mutated(self):
        self.assertIn("ebWriteMaintScriptCopy", EXEC)
        self.assertIn("/var/lib/kagura/maintscripts", EXEC)
        # The old helpers opened the package-owned file for writing and replaced
        # its contents. Reintroducing either would make dpkg installs destructive.
        self.assertNotIn("KGEnsureGawkPostinstNoop", EXEC)
        self.assertNotIn("KGNeutralizeSpringBoardRestartScripts", EXEC)

    def test_wrapper_keeps_the_springboard_guard(self):
        self.assertIn("sbreload()", EXEC)
        self.assertIn("launchctl()", EXEC)
        self.assertIn("killall()", EXEC)


if __name__ == "__main__":
    unittest.main(verbosity=2)
