# KAGURA contributor guide

KAGURA hosts private iOS frameworks within a sandboxed application and runs
guest applications separately. It targets iOS 17 and later on physical devices;
the simulator is not supported. Changes involving private frameworks require
device testing in addition to host tests.

## Repository layout

`Sources/` is grouped by role:

- `App/`: the host entry point (`main.m`), startup, and the bridging header and
  Swift helpers used by it.
- `Home/`: SpringBoardHome integration, icons, launch targets, wallpaper policy
  and home-screen UI.
- `Guest/`: guest sessions, the exec bridge, Linux runtime and ELF packaging.
- `CoverSheet/`: the hosted lock screen.
- `Poster/`: `.tendies` import and rendering; experimental rendering is
  disabled by default.
- `Tweaks/`: tweak loading, policy, settings and the Substrate-compatible API.
- `Signing/`: the Mach-O signer, guest signing and in-place tweak signing.
- `Environment/`: firmware import, setup, dpkg/APT state and IPA installation.
- `Runtime/`: shared runtime helpers (method swizzling, hook replacement,
  support libraries, boot gate and status bar).
- `BindFS/`: path remapping, split into the libc interposition (`KGBindFS`) and
  the Foundation-level rewrites (`KGBindFSObjC`).
- `LC/`: the LiveContainer-derived guest runtime and its private-framework
  shims.
- `Resources/Extensions/`: bundled extension manifests and binaries.
- `Tools/tests/`: host-side tests; `project.yml` is the XcodeGen project source.

## Build and test

Generate the Xcode project with `xcodegen generate` after changing project inputs.
Do not edit the generated project by hand. An unsigned device build can be made
with:

```sh
xcodebuild -project KAGURA.xcodeproj -scheme KAGURA -configuration Debug \
  -sdk iphoneos -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
```

Run `bash Tools/tests/test-tweak-host.sh`, `python3 Tools/tests/test-firmware.py`,
`python3 Tools/tests/test-signing.py`, `python3 Tools/tests/test-tendies-import.py`,
and `python3 Tools/tests/test-url-router.py` for the relevant changes. Run
`git diff --check` before committing. A successful unsigned build does not
establish that a device will accept or run the app; deployment requires an
appropriate signing identity and provisioning profile.

## Safety and implementation notes

- Preserve existing guest data, package state, tweak files and disabled lists.
- Match existing Objective-C style and use guarded private API calls. Do not
  load CoverSheet before home initialization; early loading can break startup.
- Animate window content rather than transforming a `UIWindow` itself.
- Use runtime bounds rather than hard-coded display dimensions. Keep diagnostic
  probes opt-in and avoid logging credentials or private device identifiers.
- Keep signing keys, passwords, provisioning profiles, device identifiers and
  local build artifacts out of commits and distribution packages.
- Validate UI changes on a device, including startup, guest launch and exit,
  CoverSheet gestures and tweak loading as applicable. Clearly report checks
  that could not be performed.

This file is intended as the basis for the public repository's `AGENTS.md`;
review it against the public tree and its build instructions before publishing.
