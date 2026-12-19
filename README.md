# Escapist

**A roothide userland and home screen that run inside an app, on an iPhone that is not jailbroken.**

Escapist installs the [OwnGoal Stripe](https://github.com/owngoal-dev/owngoal-stripe) roothide bootstrap into its own
data container. It then runs the bootstrap's programs, package managers, tweaks and a SpringBoard-style home screen as
processes of the app itself. iOS is never modified, nothing outside the app is read or written, and no JIT is used.
Every program is signed with your own sideloading certificate before it runs.

> Escapist is experimental software for people who are comfortable reading logs. Expect rough edges, and expect some
> tweaks not to work.

---

## Contents

- [What you get](#what-you-get)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Using Escapist](#using-escapist)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [Building from source](#building-from-source)
- [Repository layout](#repository-layout)
- [Status](#status)
- [License and credits](#license-and-credits)

---

## What you get

**A home screen.** The home screen is built on iOS's own SpringBoardHome framework, the same code the real SpringBoard
uses. You get pages, folders, the App Library, edit mode, light and dark appearance, large icons and wallpaper dimming.
Widgets are drawn by each app's own WidgetKit extension, running in a separate process, and you add them with the
standard Add Widget sheet. A navigation bar at the bottom provides Back, Home and an app switcher.

**A real package manager.** Sileo and Zebra run as root against apt and dpkg, so `.deb` packages from the usual
repositories install and upgrade as they would on a jailbroken device. Programs are signed automatically when they first
run or are loaded.

**Tweaks.** [ElleKit](https://github.com/evelyneee/ellekit) injects tweaks into the processes their filters name,
including Escapist's SpringBoard. Function hooks are applied by rewriting symbol pointers (GOT rebinding) instead of
patching code, so no JIT is needed.

**Rootless packages.** Packages built for rootless jailbreaks (`iphoneos-arm64`) can be converted automatically with
roothide Patcher when you install them. This is behind an opt-in switch in the loader.

**Your own apps.** Decrypted `.ipa` files can be imported and launched from the home screen. Each app gets its own data
container, and App Groups and URL opening work between apps.

**A terminal.** NewTerm and the bootstrap's shells, coreutils and other command-line tools run with a pseudo-terminal,
job control, pipes and `fork`/`exec`.

## How it works

```
Escapist.app (host)
├─ Kernel ........ virtual process table, launchd, signing, TTYs, app list
├─ Shell UI ...... shows the guests' scenes, navigation bar, app switcher, loader
└─ LiveProcess.appex — guest runtime: one extension process per guest program
     └─ bash, apt, dpkg, Sileo, Zebra, NewTerm, sideloaded apps,
        Escapist's SpringBoard, widget hosts …
```

- **One extension process per program.** To iOS, every guest program is an instance of Escapist's app extension. The
  host app keeps a virtual process table that has PIDs, parents, process groups, sessions, credentials, `wait` and
  signals.
- **Emulated system calls.** In each guest, calls such as `fork`, `exec`, `posix_spawn`, `kill`, `getuid`, launchd and
  Mach service lookups are redirected to the host. `exec` starts a new extension process under the same virtual PID.
  `fork` runs the child inside the same process and rolls memory, descriptors and signal state back when it ends. A
  child that would block on an empty pipe is set aside until the parent waits.
- **Signing.** Every Mach-O is signed with your certificate (via ZSign) before it is executed or loaded, and the
  program's original entitlements are kept so that checks that depend on them still work.
- **Paths.** The bootstrap lives in a randomly named `.jbroot-…` folder, as on roothide. A replacement
  `roothideinit.dylib` points `jbroot()` at it. Files the bootstrap expects outside the jbroot (`/var/mobile`, `/tmp`)
  are provided in a private `rootfs` folder.
- **File ownership.** Inside the app every file really belongs to the same user. The ownership and set-id bits a file is
  meant to have are stored in an extended attribute and reported by `stat()`, so `sudo`, `login` and setuid helpers
  behave.

The design document, [CLAUDE.md](CLAUDE.md), describes every subsystem in detail, including the places where a
workaround stands in for something an app cannot do (§4.7).

## Requirements

- An arm64e iPhone. Escapist is developed and tested on an **iPhone 13 mini running iOS 27.0.1**. Other devices and
  versions may work but are untested.
- [SideStore](https://sidestore.io) or [AltStore](https://altstore.io), and a signing certificate exported as `.p12`.
  TrollStore is not supported on iOS 27.
- An internet connection for the first install.

Entitlements are limited to what your certificate allows. For example, apps that need the extended virtual addressing
entitlement (such as Chrome) cannot run when the certificate does not grant it.

## Installation

1. **Add the source.** In SideStore or AltStore, add this source and install Escapist from it:

   ```
   https://raw.githubusercontent.com/Aquaappl/aaa/altstore/apps.json
   ```

   Alternatively, download `Escapist.ipa` from the
   [latest release](https://github.com/Aquaappl/aaa/releases/latest) and sideload it yourself.

2. **Import your certificate.** Open Escapist. The loader asks for the `.p12` certificate (and its password) that your
   sideloading tool uses. Escapist signs every guest program with it.

3. **Install the bootstrap.** Tap **Install**. Escapist then:
   1. downloads the OwnGoal Stripe bootstrap and unpacks it into the jbroot,
   2. signs its programs and runs the bootstrap's setup,
   3. adds the package sources and runs `apt-get update`,
   4. installs Sileo, Zebra, ElleKit and PreferenceLoader,
   5. starts the home screen.

   The first install takes a few minutes, mostly for signing. The bootstrap and all packages are downloaded from their
   usual sources at this point. None of them, and no Apple firmware or binaries, are included in this repository or in
   its releases.

The default terminal password for `mobile` is `alpine`. Change it with `passwd`.

## Using Escapist

### The loader

Open the loader from the **Escapist** icon on the home screen. It is based on Dopamine's interface and offers:

| Item | What it does |
|---|---|
| Restart SpringBoard | Restarts Escapist's home screen (a respring). Apps are closed, as on iOS. |
| Restart userspace | Restarts every guest program. |
| Install a .deb, .ipa or .tipa | Installs a package with apt, or imports an app. |
| Settings › Tweak Injection | Turns tweak loading on or off for all programs. |
| Settings › Rootless packages | Offers rootless packages in Sileo and Zebra and converts them on install (see below). |
| Settings › Signing certificate | Replaces the certificate used for signing. |
| Settings › Wallpaper | Picks a home screen wallpaper from your photos, then lets you move and scale it. |
| Settings › Logs | Collects every log into one report that you can share. |
| Settings › Uninstall | Removes the bootstrap, all packages and their data. |

### Packages and tweaks

Use Sileo or Zebra as you would on a jailbroken device. Packages for roothide (`iphoneos-arm64e`) install directly.
After installing a tweak, respring from the package manager or the loader.

Most tweaks that hook Objective-C methods work. Tweaks that patch code inside the shared cache, or that depend on parts
of iOS that Escapist does not reproduce, do not work. See [Limitations](#limitations).

### Rootless packages

With **Settings › Rootless packages** turned on:

- package lists show rootless (`iphoneos-arm64`) packages that have no roothide build as installable;
- when such a package is installed, from Sileo, Zebra, apt or the loader, it is first converted with
  [roothide Patcher](https://github.com/roothide/Patcher) (`AutoPatches` mode), exactly as the Patcher app would do.

After switching it, reopen Sileo and Zebra, which read the package lists when they start. Patcher
(`com.roothide.patcher`) is installed along with the first converted package. Conversion adds a few seconds to a minute per package.
Converted packages are not guaranteed to work. Escapist redirects `/var/jb` paths in data, but it cannot rewrite code at
run time.

### Your own apps

Import a decrypted `.ipa` or IPA-format `.tipa` with **Install a .deb, .ipa or .tipa** on the loader's front page. The app appears on the home screen. To delete an imported app, use **Delete App** in edit mode. Apps installed by a package
manager are removed with that package manager instead.

### The navigation bar

- **◀ Back** closes the topmost sheet or goes back one screen in the front app. If the app does not respond, it goes
  home.
- **● Home** returns to the home screen without closing the app.
- **▢ Switcher** shows the open apps as cards. Swipe a card up to close the app.

## Limitations

Escapist runs entirely inside a sandboxed app, which sets some hard limits:

- **Not available:** the lock screen, Control Center, Notification Center and the Settings app. iOS's own apps, such as
  Safari and Settings, cannot be run inside Escapist.
- **The status bar** is drawn by Escapist's SpringBoard with UIKit's own status bar class, as on iOS, so status bar tweaks
  loaded into SpringBoard can hook it. Its contents are the values UIKit gives every app. If it cannot be made, iOS's
  status bar of the Escapist window is shown instead. Tweaks for hardware Escapist does not reproduce, such as the
  Dynamic Island, do not apply.
- **No code patching.** `MSHookFunction` and similar are emulated by rebinding symbol pointers. Calls made from inside
  iOS's shared cache cannot be redirected.
- **Icon themes** that work through IconServices are not drawn by Escapist's home screen. Icon maps written by
  [LumenBoard](https://github.com/xsxs18-dev/LumenBoard) are read directly.
- **Entitlements** are limited to what your certificate grants, and every guest shares Escapist's keychain access group.
- **Background execution** follows Escapist's own: when Escapist is suspended, so is everything inside it. Audio
  playback reported through Now Playing keeps Escapist alive.

## Troubleshooting

- **Collect logs first.** Open **Loader › Settings › Logs**. Escapist gathers the kernel, guest, install and widget
  logs into a single report. The report starts with a list of problems, then lists processes, packages and tweaks.
  Share it from the same screen.
- **Check the build ID.** The report and the loader show the build ID. Sideloading tools sometimes reinstall an older
  build, so check this before reporting an issue.
- **A tweak does not load.** The report lists, for each process, which tweaks were loaded and which ones were not meant
  for it.
- **The home screen keeps crashing.** After three crashes in a row, Escapist opens the loader. Turn off Tweak Injection,
  respring, and remove the tweak that causes it.
- **A crash report** (`.ips`) can be found in iOS Settings › Privacy & Security › Analytics & Improvements ›
  Analytics Data.

## Building from source

Escapist builds on macOS with Xcode and [XcodeGen](https://github.com/yonaskolb/XcodeGen):

```sh
scripts/build.sh            # builds an unsigned Escapist.ipa / Escapist.tipa
```

`OpenSSL.xcframework` (used by ZSign) is downloaded at build time. To check syntax on any machine with clang and an iOS
SDK:

```sh
SDK=/path/to/iPhoneOS.sdk scripts/check.sh
```

Every push to the development branch is built by GitHub Actions. Each build is published as a release named
`build-<commit>` and added to the AltStore / SideStore source.

## Repository layout

| Path | Contents |
|---|---|
| `Sources/Escapist/Kernel` | Virtual processes, launchd, built-in commands, TTYs, signing, the app list |
| `Sources/Escapist/Install` | The bootstrap installer and a streaming tar/zstd reader |
| `Sources/Escapist/UI` | The shell (scenes, navigation bar, switcher) and the loader |
| `Sources/LiveProcess` | The guest runtime: system call redirection, `fork`, spawning, files, services, tweaks |
| `Sources/SpringBoard` | Escapist's SpringBoard, built on SpringBoardHome |
| `Sources/WidgetHost`, `Sources/WidgetCommon` | Out-of-process hosting of WidgetKit extensions |
| `Sources/RootHideInit` | The replacement `roothideinit.dylib` |
| `Sources/Shared` | The host–guest protocol, RPC, file ownership, package index rewriting |
| `third_party` | Vendored code (see below) |
| `scripts` | Build and check scripts, the AltStore source generator |

## Status

Confirmed on a device:

- installing the bootstrap; Sileo and Zebra installing packages as root;
- the home screen, folders, App Library, edit mode, widgets and widget taps;
- sideloaded apps such as YouTube, Spotify and to-do apps;
- tweaks such as Cylinder Reborn, including rootless builds converted with roothide Patcher;
- the app switcher.

The native Customize sheet, on-device icon segmentation for clear and tinted styles, and SpringBoard's deck layout and snapshot views are experimental. Escapist manages its own app switching and dismissal.

Recently added, but not yet confirmed on a device: SpringBoard's own status bar, Move and Scale for wallpapers, status bar style following the front app, icon badges, deleting apps
from edit mode, background audio, respring requests from apps and tweaks, and LumenBoard theme icons.

The design document [CLAUDE.md](CLAUDE.md) tracks the current state and known issues (§5).

## License and credits

Escapist is licensed under the **GNU Affero General Public License v3.0** ([LICENSE](LICENSE)), because it includes
code from LiveContainer.

Third-party code in this repository, each under its own license:

| Code | Where | License |
|---|---|---|
| [LiveContainer](https://github.com/LiveContainer/LiveContainer) (a subset, including its ZSign and MultitaskSupport) | `third_party/livecontainer` | AGPL-3.0 |
| [litehook](https://github.com/LiveContainer/litehook) | `third_party/livecontainer/litehook` | MIT |
| [Dopamine](https://github.com/opa334/Dopamine)'s interface (the loader) | `third_party/dopamine` | MIT |
| [Zstandard](https://github.com/facebook/zstd) single-file decoder | `third_party/zstd` | BSD |
| [OpenSSL](https://github.com/krzyzanowskim/OpenSSL) (downloaded at build time) | — | Apache-2.0 |

Changes made to each vendored copy are recorded in its `VENDOR.md`.

Escapist builds on the work of the [roothide](https://github.com/roothide) project, the
[OwnGoal Stripe](https://github.com/owngoal-dev/owngoal-stripe) bootstrap, [Procursus](https://github.com/ProcursusTeam),
ElleKit, LiveContainer and Dopamine. Escapist is not affiliated with, or endorsed by, Apple, roothide, OwnGoal,
LiveContainer or Dopamine. All trademarks belong to their owners.
