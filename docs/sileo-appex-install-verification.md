# Real Sileo installation in LiveProcess.appex

Verified on iPhone 16e (iOS 27.0.1), 2026-10-23. No host in-process guest backend was used.

## Result

Sileo's normal DownloadManager queue resolved a local `.deb`, confirmed it through
`DownloadsTableViewController.confirmQueued`, and ran its normal APTWrapper install.
The fixture has no scripts, dependencies, triggers, or executables.

- Package: `jp.amania.kagura.install-probe`, version `1.0`, architecture `iphoneos-arm64`.
- Real apt exit status: **0**.
- Canonical dpkg status: **`Status: install ok installed`**, version `1.0`.
- Actual payload: `/var/jb/usr/share/kagura-install-probe/payload.txt` in the host bindfs.
- Payload bytes: `kagura-real-dpkg-placement-v1\n`.
- Canonical `info/jp.amania.kagura.install-probe.list` contains the payload path.
- Sileo re-read the live database: installed package count increased from **68 to 69**.

The payload, canonical database, and file list were independently copied from the host
container, not inferred from the guest's success report. The checker passed. A separate
appex apt probe also successfully unpacked and configured the cached neofetch package.

This verifies package-manager placement in the sandboxed rootless filesystem. It does
not grant kernel privileges or make arbitrary jailbreak tweaks compatible with iOS 27.
NextUp's missing `com.opa334.libsandy` dependency is not fabricated or bypassed.

## Fixes

1. Own rewritten argv for the complete bridgeSpawn call, including recursive calls.
2. Prepend `--admindir` before dpkg actions: after `--unpack`, it was an archive operand.
3. Preserve the parent's heap when apt's emulated fork child destroys its keep-fd set.
   Only libapt-pkg's child-side C++ delete is suppressed; the resumed parent reclaims
   the shared nodes. Child-only allocations can remain until the extension exits.
4. Clear libapt Configuration before re-entering main so `--version`/simulation flags
   and prior options cannot leak into a later install.
5. Serialize top-level package tools, including signature verification and dpkg-deb,
   to prevent their process-global stdout redirections from corrupting apt JSON.
   Nested apt children are not blocked by that lock; acquire methods use private FDs.
6. Give apt the physical method directory and register those paths with the method
   bridge, so file/copy method checks work without a kernel-visible `/var/jb`.
7. Keep dpkg output on the parent's private descriptors so Sileo receives real errors.
8. Report failed Sileo posix_spawn calls to the completion callback and close their pipes.

## Reproduce

Apply `Tools/sileo/patch-sileo.sh`, build Sileo Release **without TARGET_SANDBOX**, then
run `Tools/sileo/package-sileo.sh`. Do not copy the stock executable into the payload:
it must be converted to MH_DYLIB and signed before the appex can load it.

Generate a fresh, harmless fixture:

```sh
python3 Tools/tests/make-install-probe.py build/install-probe.deb
```

Copy it to host `Documents/install-probe.deb` using devicectl, then launch the host with:

```json
{
  "KAGURA_GUEST_BACKEND": "apex",
  "KAGURA_TAP_BUNDLE": "org.coolstar.SileoStore",
  "KAGURA_SILEO_INSTALL_DEB": "Documents/install-probe.deb"
}
```

Do **not** set `KAGURA_APEX_EXEC_PROBE` for this test; that separate diagnostic directly
reinstalls neofetch and does not cover Sileo's queue. The Sileo probe is explicitly opt-in,
rejects already-installed fixtures or unexpected dependency/removal plans, and refuses
simulator/sandbox builds. A normal launch never starts it.

Copy the result from the extension's
`Documents/Data/Application/SileoData/Documents/kagura-install-result.json`. Copy the
canonical status, payload, and `.list` from host `Documents/bindfs/var/jb/`. Then run:

```sh
python3 Tools/tests/check-install-probe.py result.json status payload.txt package.list
python3 Tools/tests/test-install-probe.py
```

The evidence checker rejects nonzero apt exit, unpacked-but-unconfigured status, wrong
payload bytes, duplicate package records, and missing file-list registration. Repeat
testing requires removing the fixture through the package manager first; the probe
does not silently overwrite an existing installation or edit the database.
