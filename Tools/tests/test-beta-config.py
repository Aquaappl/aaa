#!/usr/bin/env python3
"""Guard the public/closed-beta split and keep secrets out of the repo."""
import pathlib
import re
import sys
from datetime import datetime

root = pathlib.Path(__file__).resolve().parents[2]
config = (root / "Sources/Beta/KGBetaConfig.h").read_text()
gitignore = (root / ".gitignore").read_text()
failures = []


def check(name, condition):
    print(("PASS: " if condition else "FAIL: ") + name)
    if not condition:
        failures.append(name)


check("public channel is the committed default", '#define KGBETA_CHANNEL @"public"' in config)
check("public build has no expiry", '#define KGBETA_EXPIRES @""' in config)
check("public build has no endpoint", '#define KGBETA_ENDPOINT @""' in config)
check("public build has no token", '#define KGBETA_TOKEN @""' in config)
check("local beta header is gitignored", "Sources/Beta/KGBetaConfig.local.h" in gitignore)

local = root / "Sources/Beta/KGBetaConfig.local.h"
if local.exists():
    text = local.read_text()
    check("local channel is closed-beta", '#define KGBETA_CHANNEL @"closed-beta"' in text)
    match = re.search(r'#define KGBETA_EXPIRES @"([^"]+)"', text)
    check("local expiry is present", match is not None)
    if match:
        try:
            datetime.fromisoformat(match.group(1))
            check("local expiry is ISO8601", True)
        except ValueError:
            check("local expiry is ISO8601", False)

print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
