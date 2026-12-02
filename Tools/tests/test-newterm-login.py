#!/usr/bin/env python3
"""Regression check for NewTerm's rootful and rootless login paths."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "Sources/Guest/KGExecBridge.m").read_text()


class NewTermLoginTests(unittest.TestCase):
    def test_login_paths_use_the_same_virtual_shell(self):
        for path in ("/var/jb/usr/bin/login", "/usr/bin/login", "/bin/login"):
            self.assertIn(
                f'KGExecBridgeRegister("{path}", (void *)ebLoginShellEntry)',
                SOURCE,
            )


if __name__ == "__main__":
    unittest.main()
