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
APT = (ROOT / "Sources/Environment/KGAPTPayload.m").read_text()
METHODS = (ROOT / "Sources/Environment/KGAPTMethods.m").read_text()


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
    def test_unwired_gpgv_method_fails_closed(self):
        gpgv = METHODS.split('if (strcasecmp(access, "gpgv") == 0)', 1)[1].split('if (strcasecmp(access, "file") == 0)', 1)[0]
        self.assertIn('sendFailure(uri, "Repository signature verifier unavailable")', gpgv)
        self.assertNotIn('msgSend("201 URI Done"', gpgv)

    def test_compression_loads_signed_extension_bundle_first(self):
        helper = APT.split("static void *KGAptOpenCompressionLibrary", 1)[1].split("static int KGAptXzMain", 1)[0]
        self.assertLess(helper.index("NSBundle.mainBundle.bundlePath"), helper.index("KGAptStageDir()"))
        self.assertIn('KGAptOpenCompressionLibrary(@"lzmasbh.5.dylib")', APT)
        self.assertIn('KGAptOpenCompressionLibrary(@"zstdsbh.1.dylib")', APT)

    def test_apt_loads_and_rebinds_bundled_images(self):
        loader = APT.split("static void *KGAptLoadMain", 1)[1].split("static int (*g_aptGetMain)", 1)[0]
        self.assertLess(loader.index("NSBundle.mainBundle.bundlePath"), loader.index("KGAptStageDir()"))
        rebinder = APT.split("static void KGAptRebindImages", 1)[1].split("static void **g_aptConfiguration", 1)[0]
        self.assertIn('stringByAppendingPathComponent:@"APTPayload"', rebinder)
        self.assertIn("strstr(name, bundle)", rebinder)

    def test_apt_archives_are_prefetched_from_the_same_lists(self):
        # Sileo runs apt with --no-download after its own downloader. When that
        # downloader skipped or version-mismatched a dependency, apt must find the
        # exact archive in its cache. Prefetch from the apt lists apt resolves.
        self.assertIn("ebPrefetchAptArchives", EXEC)
        self.assertIn("var/jb/var/lib/apt/lists", EXEC)
        self.assertIn("var/jb/var/cache/apt/archives", EXEC)
        self.assertNotIn("removed apt --no-download", EXEC)


class MaintainerScriptContracts(unittest.TestCase):
    def test_bash_child_does_not_free_parent_heap(self):
        hook = EXEC.split("static void h_bashFree(void *pointer)", 1)[1].split("\n}", 1)[0]
        self.assertIn("g_child && g_child->active", hook)
        self.assertIn("free(pointer)", hook)
        rebind = EXEC.split('if (!strcmp(bn, "bash"))', 1)[1].split("\n    }", 1)[0]
        self.assertIn("(void *)free", rebind)
        self.assertIn("(void *)h_bashFree", rebind)
        loader = EXEC.split('g_bashMain = dlsym(bh, "main");', 1)[1].split(
            'KGExecBridgeRegister("/var/jb/bin/bash"', 1)[0]
        self.assertIn("litehook_rebind_symbol", loader)
        self.assertIn("(void *)h_bashFree", loader)

    def test_bash_gets_bindfs_hooks_after_dlopen(self):
        loader = EXEC.split('g_bashMain = dlsym(bh, "main");', 1)[1].split(
            'KGExecBridgeRegister("/var/jb/bin/bash"', 1)[0]
        self.assertIn('{"stat", "lstat", "faccessat",', loader)
        self.assertIn('"open", "fopen", "opendir", NULL}', loader)
        self.assertIn("ebRebindByNameInImage(mh, names[i], hook, YES)", loader)

    def test_fork_restores_stack_before_reading_tls_result(self):
        fork = EXEC.split("static pid_t h_fork(void)", 1)[1].split("// vfork is rebound", 1)[0]
        self.assertIn('"mov %0, sp"', fork)
        self.assertIn("ebStackSave(c, (const void *)stackPointer)", fork)
        self.assertIn("ebStackRestore(cc);\n        return g_child->vpid;", fork)

    def test_vfork_uses_fork_entry_directly(self):
        self.assertNotIn("static pid_t h_vfork(", EXEC)
        self.assertIn('if (!strcmp(name, "vfork")) return (void *)h_fork;', EXEC)
        self.assertIn('ebRebindAllImages((void *)o_vfork, (void *)h_fork)', EXEC)

    def test_scripts_are_wrapped_not_mutated(self):
        self.assertIn("ebWriteMaintScriptCopy", EXEC)
        self.assertIn("/var/jb/var/lib/kagura/maintscripts", EXEC)
        # /var/lib is not a bindfs prefix: mapping it hits the device's real
        # /var/lib and mkdir fails with EPERM, disabling the wrapper entirely.
        self.assertNotIn('KGBindfsMapPath("/var/lib/kagura', EXEC)
        # The old helpers opened the package-owned file for writing and replaced
        # its contents. Reintroducing either would make dpkg installs destructive.
        self.assertNotIn("KGEnsureGawkPostinstNoop", EXEC)
        self.assertNotIn("KGNeutralizeSpringBoardRestartScripts", EXEC)

    def test_wrapper_keeps_the_springboard_guard(self):
        self.assertIn("sbreload()", EXEC)
        self.assertIn("launchctl()", EXEC)
        self.assertIn("killall()", EXEC)
        # securityd is a real system daemon: the guest killall reached it and
        # took the host process down with it (libsandy never left half-configured).
        self.assertIn("*securityd*", EXEC)

    def test_bash_scripts_do_not_fall_back_to_dash(self):
        self.assertIn("ebMaintScriptRequestsBash(realScript)", EXEC)
        self.assertIn('ebRegisteredShell("/var/jb/bin/bash")', EXEC)
        self.assertIn('Bash maintainer script requires unavailable interpreter', EXEC)

    def test_update_alternatives_is_skipped_without_forking(self):
        # The dash vfork bridge loses the calling shell after this command
        # (the child exits 0, the parent then _exit(127)). Replace the command
        # word in the runtime copy with the `true' builtin instead of defining a
        # hyphenated shell function, which `sh' rejects as an invalid identifier.
        self.assertIn("ebSkipUpdateAlternatives(joined", EXEC)
        self.assertNotIn("update-alternatives() {", EXEC)
        self.assertIn("withTemplate:@\"$1true\"", EXEC)


if __name__ == "__main__":
    unittest.main(verbosity=2)
