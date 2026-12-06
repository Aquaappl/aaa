# Escapist

Escapist runs a roothide userland (the [OwnGoal Stripe](https://github.com/owngoal-dev/owngoal-stripe)
bootstrap) and a home screen **inside an app**, on an iPhone that is not jailbroken. iOS itself is never
modified: every program runs as one of the app's own extension processes, signed with your sideloading
certificate, with fork/exec/signals/launchd emulated by the app. There is no JIT.

脱獄していない iPhone で、アプリの中に roothide のユーザーランドとホーム画面を動かすアプリです。iOS 本体には
手を付けず、JIT も使いません。

What works today: installing the bootstrap, Sileo and Zebra (apt/dpkg as root), sideloaded decrypted apps,
a home screen built on iOS's own SpringBoardHome (folders, App Library, widgets drawn by the apps' own
WidgetKit extensions), tweaks through ellekit (GOT rebinding instead of code patching), and rootless packages
converted with roothide Patcher. See [CLAUDE.md](CLAUDE.md) for the design, the limits of running inside an
app (§4.7), and the current state (§5).

## Install

1. Add this source to SideStore or AltStore and install Escapist from it:
   `https://raw.githubusercontent.com/Aquaappl/aaa/altstore/apps.json`
   (or download `Escapist.ipa` from the latest [release](https://github.com/Aquaappl/aaa/releases/latest) and sideload it).
2. Open Escapist, import your signing certificate (.p12) from the loader, then tap Install.
   The bootstrap and packages are downloaded from their usual sources at that point; none of them, and no
   Apple firmware or binaries, are in this repository or in the releases.

Tested on iPhone 13 mini, iOS 27.0.1. Not for the lock screen, Control Center or the Settings app.

## Build

`scripts/build.sh` builds the unsigned `.ipa` on macOS (XcodeGen + Xcode; OpenSSL.xcframework is downloaded
at build time). `scripts/check.sh` is a quick syntax check with clang and an iOS SDK on any machine.

## License

Escapist is licensed under the **GNU Affero General Public License v3.0** ([LICENSE](LICENSE)), because it
includes code from LiveContainer.

Third-party code in this repository, each under its own license (see the folders):

| Code | License |
|---|---|
| [LiveContainer](https://github.com/LiveContainer/LiveContainer) (subset, incl. its ZSign and MultitaskSupport) — `third_party/livecontainer` | AGPL-3.0 |
| [litehook](https://github.com/LiveContainer/litehook) — `third_party/livecontainer/litehook` | MIT |
| [Dopamine](https://github.com/opa334/Dopamine)'s UI (the loader) — `third_party/dopamine` | MIT |
| [Zstandard](https://github.com/facebook/zstd) single-file decoder — `third_party/zstd` | BSD |
| [OpenSSL](https://github.com/krzyzanowskim/OpenSSL) (downloaded at build time, linked into the app) | Apache-2.0 |

What each vendored copy changes is recorded in its `VENDOR.md`. Escapist is not affiliated with Apple,
roothide, OwnGoal, LiveContainer or Dopamine.
