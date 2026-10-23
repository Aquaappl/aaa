#!/usr/bin/env python3
"""Check independently copied evidence of a real Sileo/appex package install."""
import argparse
import json
from pathlib import Path

PACKAGE = "jp.amania.kagura.install-probe"
PAYLOAD_PATH = "/var/jb/usr/share/kagura-install-probe/payload.txt"


def verify(result, status, payload, file_list):
    assert result["outcome"] == "success", result
    assert result["aptExitStatus"] == 0, result
    assert result["package"] == PACKAGE and result["version"] == "1.0"
    assert result["payloadMatches"] is True and result["dpkgRegistered"] is True
    records = []
    for stanza in status.replace("\r\n", "\n").split("\n\n"):
        fields = dict(line.split(": ", 1) for line in stanza.splitlines() if ": " in line and not line.startswith(" "))
        if fields.get("Package") == PACKAGE:
            records.append(fields)
    assert len(records) == 1, records
    assert records[0]["Version"] == "1.0", records
    assert records[0]["Status"] == "install ok installed", records
    assert payload == b"kagura-real-dpkg-placement-v1\n", payload
    assert PAYLOAD_PATH in file_list.splitlines(), file_list


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("result", "status", "payload", "file_list"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    verify(json.loads(args.result.read_text()), args.status.read_text(), args.payload.read_bytes(), args.file_list.read_text())
    print("PASS: Sileo APT exit 0, dpkg installed 1.0, payload bytes and dpkg file list match")
