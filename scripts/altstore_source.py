#!/usr/bin/env python3
"""Add a build to the AltStore / SideStore source (apps.json, AltStore's source format v2).

Usage: altstore_source.py <apps.json> <Escapist.ipa> <version> <build> <download url> <commit>

The app's permissions are read from the built .ipa (privacy usage descriptions from Info.plist) and
from the entitlements files in the tree (the build is unsigned, so the .ipa carries none): AltStore
and SideStore check that what an app asks for is declared by its source. The newest version is
first; the last 20 are kept.
"""
import datetime
import json
import os
import plistlib
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.environ.get("GITHUB_REPOSITORY", "Aquaappl/aaa")


def privacy_from_ipa(ipa):
    with zipfile.ZipFile(ipa) as z:
        name = next(n for n in z.namelist() if n.count("/") == 2 and n.endswith(".app/Info.plist"))
        info = plistlib.loads(z.read(name))
    return info, {k: v for k, v in sorted(info.items()) if k.startswith("NS") and k.endswith("UsageDescription")}


def entitlements():
    keys = set()
    for rel in ("Sources/Escapist/Escapist.entitlements", "Sources/LiveProcess/LiveProcess.entitlements"):
        with open(os.path.join(ROOT, rel), "rb") as f:
            keys.update(plistlib.load(f).keys())
    return sorted(keys)


def main():
    path, ipa, version, build, url, commit = sys.argv[1:7]
    info, privacy = privacy_from_ipa(ipa)
    try:
        with open(path) as f:
            source = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        source = {}

    source.update({
        "name": "Escapist",
        "identifier": "org.aquaappl.escapist.source",
        "subtitle": "A roothide userland and home screen inside an app.",
        "description": "Escapist runs a roothide userland (OwnGoal Stripe) and a home screen built on iOS's SpringBoardHome inside an app, on an iPhone that is not jailbroken. Nothing outside the app is changed.",
        "website": f"https://github.com/{REPO}/tree/slop",
        "tintColor": "#8E8E93",
    })
    apps = source.setdefault("apps", [])
    app = next((a for a in apps if a.get("bundleIdentifier") == "org.aquaappl.escapist"), None)
    if app is None:
        app = {}
        apps.insert(0, app)
    app.update({
        "name": "Escapist",
        "bundleIdentifier": "org.aquaappl.escapist",
        "developerName": "Aquaappl",
        "subtitle": "roothide and SpringBoard, inside an app.",
        "localizedDescription": source["description"] + "\n\nLicensed under AGPL-3.0. Source: " + source["website"],
        "category": "utilities",
        "tintColor": "#8E8E93",
        "appPermissions": {"entitlements": entitlements(), "privacy": privacy},
    })
    icon = os.environ.get("EK_ICON_URL")
    if icon:
        app["iconURL"] = icon
        source["iconURL"] = icon

    entry = {
        "version": version,
        "buildVersion": build,
        "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "localizedDescription": f"Build {commit[:12]} of the slop branch.",
        "downloadURL": url,
        "size": os.path.getsize(ipa),
        "minOSVersion": info.get("MinimumOSVersion", "18.0"),
    }
    versions = [v for v in app.get("versions", []) if v.get("version") != version]
    app["versions"] = [entry] + versions[:19]
    # AltStore 1.x reads these from the app itself
    for k in ("version", "date", "downloadURL", "size", "localizedDescription"):
        app[k if k != "localizedDescription" else "versionDescription"] = entry[k]
    source.setdefault("news", [])

    with open(path, "w") as f:
        json.dump(source, f, indent=2, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main()
