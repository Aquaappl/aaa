#!/usr/bin/env python3
"""Terminal input contracts: the fake PTY must deliver typed bytes to the shell."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
EXEC = (ROOT / "Sources/Guest/KGExecBridge.m").read_text()


class TerminalInputContracts(unittest.TestCase):
    def test_master_write_reaches_the_shell_input(self):
        # NewTerm writes keystrokes to the PTY master; the shell reads fd 0,
        # which was dup2'ed onto the slave. The input path must translate and
        # echo only while a shell session is active.
        translate = EXEC.split("static ssize_t ebPtyInputTranslate(", 1)[1].split("\n}", 1)[0]
        self.assertIn("g_fakePtySessionActive", translate)
        self.assertIn("'\\r'", translate)
        self.assertIn("\\n", translate)
        self.assertIn("rawWrite(fd, echo, k)", translate)
        self.assertNotIn("rawWrite(slave, echo, k)", translate)

    def test_login_shell_entry_exists(self):
        self.assertIn("static int ebLoginShellEntry(", EXEC)
        self.assertIn("g_loginShellTarget", EXEC)


if __name__ == "__main__":
    unittest.main()
