#!/usr/bin/env python3
"""Check a real-device KAGURA_FS_PROBE report. No guest source patches required."""
import json
import pathlib
import sys

report = json.loads(pathlib.Path(sys.argv[1]).read_text())
fixture = report["fixture"]
apis = ("swiftData", "swiftDataMapped", "nsData", "fileHandleURL", "fileHandlePath",
        "stringURL", "stringAutoEncoding", "cStdio")
for phase in ("physicalBaseline", "virtualBefore", "aliasBefore", "aliasAfterAtomicReplace"):
    for api in apis:
        assert fixture[phase][api] is True, (phase, api, fixture[phase][api])
for key in ("missingRejected", "virtualAtomicWrite", "resolvedNamespace"):
    assert fixture[key] is True, (key, fixture.get(key))
snapshots = list(report["snapshots"].values())
assert len(snapshots) == 2
for item in snapshots:
    assert item["sameBytes"] is True and item["swiftBytes"] == item["cBytes"] > 0, item
    assert item["packageRecords"] > 0, item
assert snapshots[0]["cBytes"] == snapshots[1]["cBytes"]
assert snapshots[0]["packageRecords"] == snapshots[1]["packageRecords"]
print(f"PASS: 8 file APIs, virtual/physical paths, symlinks, atomic replacement, missing-file errors; {snapshots[0]['packageRecords']} status records visible through both paths")
