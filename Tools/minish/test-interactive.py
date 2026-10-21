#!/usr/bin/env python3
"""Host-side regression tests for socketpair-style (non-TTY) input."""
import pathlib
import subprocess

root = pathlib.Path(__file__).resolve().parents[2]
build = root / "build" / "minish-tests"
build.mkdir(parents=True, exist_ok=True)
wrapper = build / "main.c"
wrapper.write_text('extern int minish_main(int, char **);\n'
                   'int main(int n, char **v) { char *a[] = {"-sh", 0}; return n > 1 ? minish_main(n, v) : minish_main(1, a); }\n')
binary = build / "minish-test"
subprocess.run(["clang", "-std=gnu11", "-g", "-fsanitize=address,undefined",
                str(root / "Tools/minish/minish.c"), str(wrapper), "-o", str(binary)], check=True)

def run(data, expected=0):
    result = subprocess.run([str(binary)], input=data, capture_output=True, timeout=5)
    assert result.returncode == expected, (result.returncode, result.stderr)
    return result.stdout

assert b"\r\nhello\n" in run(b"echo hello\r\x04")
assert run(b"echo hello\r\n\x04").count(b"$ ") == 2  # CRLF is one Enter
assert b"\r\nok\n" in run(b"echo bad\x03echo ok\r\x04")
assert b"\r\nok\n" in run(b"echo \x1b[Aok\r\x04")
assert b"\r\nok\n" in run("echo é".encode() + b"\x7fok\r\x04")
assert b"\r\npartial\n" in run(b"echo partial\x04\x04")
assert b"\nunreachable\n" not in run(b"exit 7; echo unreachable\r", expected=7)
assert b"\nunreachable\n" not in run(b"for x in a b; do exit 9; done; echo unreachable\r", expected=9)
assert run(b"false\rexit\r", expected=1)
assert b"\r\nok\n" in run(b"# ; exit 9\recho ok\r\x04")
script = build / "positional.sh"
script.write_text('#!/bin/sh\n# ; exit 9\necho "$1" "$2"\nexit 0\n')
result = subprocess.run([str(binary), str(script), "first argument", "second"], capture_output=True, timeout=5)
assert result.returncode == 0 and result.stdout == b"first argument second\n", (result.returncode, result.stdout, result.stderr)
print("PASS: interactive input, CRLF, Ctrl-C, Ctrl-D, escape keys, UTF-8 erase")
