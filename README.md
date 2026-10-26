# KAGURA

KAGURA runs a complete package-management stack inside an ordinary, sandboxed iOS
app. No jailbreak, no system modification, no `SpringBoard` injection: Sileo,
`apt` and `dpkg` are loaded in-process as dynamic libraries and talk to an
emulated rootless layout under `$HOME/Documents/bindfs/var/jb`.

It exists to make a rootless userspace usable on stock iOS for development,
research and sideloaded distribution.

## Status

| Area | State |
| --- | --- |
| Sileo UI (Featured/Changes/Search/queue) | works in-process |
| `apt update` / dependency solver / archive download | works |
| `dpkg` unpack/configure and maintainer scripts | in process via the exec bridge |
| Rootless layout (`/var/jb`) | emulated through a bindfs-style path map |
| Device support | iOS 27.0+ (tested on 27.0.1, iPhone 16e) |

The app is a development preview. Expect rough edges, and read
[Security](#security) before installing anything.

### SpringBoard tweaks

KAGURA embeds **KGEllekit**, an iOS build of
[ElleKit](https://github.com/tealbathingsuit/ellekit), and loads it before
scanning tweak dylibs. Tweaks can be placed in `Documents/tweaks` or in the
emulated rootless paths under `Documents/bindfs`
(`/var/jb/Library/MobileSubstrate/DynamicLibraries`,
`/var/jb/Library/TweakInject`, etc.).
The bindfs map also exposes `/Library` and `/var/mobile/Library`, so
SnowBoard themes and Cylinder preferences resolve without editing the tweaks.

SnowBoard and Cylinder load and hook the hosted SpringBoardHome classes. Tweak
dependencies on the old rootful `CydiaSubstrate` path are rewritten to a thin
`KGCydiaSubstrate` shim, which routes every hook through KAGURA's guarded
`KGHook*` entry points and then KGEllekit. This keeps hook installation logged,
guards missing classes/methods, and avoids loading a second copy of ElleKit.

The loader also:

- spoofs `com.apple.springboard` during tweak constructors and process-name
  checks;
- provides common SpringBoard classes/methods (`SBIconController`,
  `SBIconListView`, `SBFolderView`, floating-dock and DashBoard shims);
- replaces SpringBoard's own blocking `applicationDidFinishLaunching:` with a
  no-op so tweak lifecycle hooks can run without taking over the host;
- keeps a crash marker while tweaks load and automatically disables the last
  tweak if startup dies. The **Tweak Safe Mode** row in Settings clears that
  state; `KAGURA_TWEAKS_RESET=1` does the same from the environment;
- repairs a stale `dpkg/updates/NNNN` journal and half-configured package entry
  before launching Sileo. The original status is kept as
  `status.kagura-repair-*`, and the stale journal is moved to
  `updates.kagura-repair`, so Sileo does not enter its blocking recovery path;
- runs dpkg maintainer scripts through the in-process POSIX shell with the full
  script path, makes `waitpid(-1)` honor virtual parent/child relationships, and
  treats maintainer-script `killall` as a no-op. `dpkg --configure -a` now
  completes and updates `status` without hanging or taking down the guest. The
  same operation is available manually at
  `kagura://settings/dpkg-configure`.

`Rail` and `PreferenceLoader` are skipped by default: Rail dereferences
SpringBoard-only state that the hosted process does not provide, and
PreferenceLoader still needs a resolvable `libprefs`. Set
`KAGURA_TWEAKS_SKIP=""` to opt back in.

The Settings guest has a **Preference Loader** that scans both
`var/jb/Library/PreferenceBundles` and `Library/PreferenceBundles`. The standard
SnowBoard preference bundle is staged inside the Settings guest because the
sandbox denies `mmap` of executables in the app data container. Opening
SnowboardPrefs therefore uses SnowBoard's own `Root.plist`, `IconOptions.plist`
and theme selector; KAGURA does not add SnowBoard-specific rows or preference
keys.

KAGURA also ships a TweakSettings guest (`com.creaturecoding.tweaksettings`). It
lists every PreferenceLoader entry and opens each tweak's own preference bundle.
The catalog icon is a small carrier app; the real TweakSettings guest and its
staged preference bundles live beside it, and LiveProcess loads them from the
guest bundle so the sandbox can `mmap` them. A rootless local APT repository is
staged under `var/jb/var/local/kagura-repo`; refresh Sileo and install
`com.r333d.cylinder` from there. Felicity Pro is installed under
`var/jb/Library/Themes` for SnowBoard theme validation. A draggable floating home
button is installed over the KAGURA home and guest: one tap returns home, two
taps open the running-app switcher, and its position is saved.

## Requirements

- macOS with Xcode 27 (the iOS 27 SDK) and [XcodeGen](https://github.com/yonaskolb/XcodeGen).
- An iOS 27+ device. The simulator is not supported.
- A development signing identity **with `get-task-allow`**. KAGURA loads the
  guest binaries with `dlopen`, and the sandbox only permits that for
  development-signed apps. This is also why KAGURA is distributed as an
  unsigned IPA that you re-sign, rather than through TestFlight or the App Store.
- A free Apple ID is enough: the 7-day development profile, the 3-app limit and
  the absence of App Groups/push/background modes are all supported. When the
  profile expires, re-sign and reinstall.

## Build

```sh
# 1. Provide the rootless bootstrap (see Tools/fetch-bootstrap.sh --help).
./Tools/fetch-bootstrap.sh /path/to/bootstrap.tar.zst

# 2. Generate the Xcode project and build.
xcodegen generate
KAGURA_TEAM_ID=XXXXXXXXXX \
  xcodebuild -project KAGURA.xcodeproj -scheme KAGURA \
    -configuration Debug -destination 'generic/platform=iOS' \
    -derivedDataPath DerivedData -allowProvisioningUpdates build
```

Nothing team-specific is committed: `DEVELOPMENT_TEAM` comes from the
`KAGURA_TEAM_ID` build setting, and signing uses automatic provisioning.
The app bundle is produced at
`DerivedData/Build/Products/Debug-iphoneos/KAGURA.app`.

The Debug configuration also builds `LiveProcess.appex`, `KGProbeTool` and
`KGTools`. `KGTools` is **not** optional: it contains the in-process dash/dpkg
payload that the exec bridge loads. Only the probe tool and the app extension
are Debug-only.

### Device install

```sh
xcrun devicectl device install app --device <UDID> \
  DerivedData/Build/Products/Debug-iphoneos/KAGURA.app
xcrun devicectl device process launch --device <UDID> jp.amania.kagura
```

## Using it

Neither Debug nor Release embeds Procursus, Sileo or apt firmware payloads.
Import a firmware ZIP in Bootloader before continuing. Uninstalling firmware
blocks normal startup and guest launches until firmware is imported again,
even if staged app files remain in the data container.

At startup, hold the KAGURA logo for one second to enter Bootloader. Without a
press, startup continues after two seconds. A press pauses the startup decision;
releasing before one second resumes normal startup. Background time does not
count. VoiceOver opens Bootloader directly so the entry is not time-limited.
`Continue` starts the home screen; `Recovery` provides log export. `Firmware`
imports a manifest-based ZIP and `Signing` imports a p12 identity into Keychain.

### Home-screen drag modes

Native `UIDragInteraction` and the deterministic SpringBoardHome model drag are
kept separate so automated HID tests cannot be mistaken for a real finger:

| Input | Selection |
| --- | --- |
| `KAGURA_MANUAL_TOUCH=1` | native `SBIconDragManager` path |
| `KAGURA_AUTOMATED_TOUCH=1` | custom deterministic path |
| `KAGURA_DRAG_MODE=native` | force native |
| `KAGURA_DRAG_MODE=custom` | force custom |
| default | custom (safe for HID/unknown input) |

The mode is logged as `[drag-mode] native|... automated=... manual=...`.
`Install IPA` stages an `.ipa` from Files; it extracts `Payload/*.app`, signs the
Mach-O files with the imported identity, and places it under
`Documents/Applications`. Restart KAGURA to rebuild the home icon catalog.

An IPA can also be installed with the URL scheme:

```text
kagura://install?url=https%3A%2F%2Fexample.com%2FApp.ipa
```

Only HTTPS URLs are accepted. The URL is downloaded, installed, and the result
is shown as an alert; a cold launch may need a second for the UI to appear.

The installer normalises Mach-O apps (dylib conversion, arm64 fat thinning,
`@loader_path` rpaths) and signs all Mach-O files. Post-launch compatibility is
app-specific:

| App | Install | Launch | Notes |
| --- | --- | --- | --- |
| YouTube (uYouPlus) | OK | OK | AsyncDisplayKit transaction container supplied |
| Delta 1.6 | OK | OK | Scene/storyboard app |
| AltStore 2.3 | OK | partial | reaches `LaunchViewController`; its `Application Support/Apps` creation fails |

Use the reproducer to add rows instead of testing by hand:

```sh
Tools/tests/ipa-compat.sh /path/to/App.ipa
```

It installs, launches, saves `kagura.log`, `eblog.txt` and a screenshot under
`build/minish-tests/compat/<App>-<time>/`.

### SSH

Bootloader → `SSH` starts an OpenSSH-compatible server on port 2222, or sets it
to start on the next launch. The screen shows the `ssh` command, user (`mobile`)
and a generated password, with copy actions. Shell sessions run the unmodified
Procursus **bash** 5.2.21 payload (`Resources/BashPayload`), with its original
readline/history/ncurses libraries; common external commands are provided by the
busybox applets and native in-process tools. Interactive shells keep `cd`, shell
variables and functions, and support pipelines and command substitution. Keep
KAGURA in the foreground: iOS suspends the listener when the app leaves the
foreground. This is a real SSH server (SwiftNIO SSH), not a spawn of the
bootstrap's `sshd`; the in-process bridge cannot host a forking daemon. SCP/SFTP
and port forwarding are not implemented.

```sh
ssh -p 2222 mobile@<phone-ip>
```

`Resources/BashPayload` is generated from the bootstrap with:

```sh
Tools/bash/package-bash.sh
```

The script only converts the upstream bash executable to a dlopenable dylib,
adds an `@loader_path` rpath, bundles its `@rpath` dependencies and signs them.
No bash source is patched.
Missing firmware or a missing/expired identity opens Bootloader automatically.
Firmware 1.3+ includes the in-process gpgv payload and platform package setup
(`firmware`, Sileo, substrate compatibility). Settings is not connected yet.
See [Firmware format](docs/firmware.md).

1. Launch KAGURA. The home screen shows a Sileo icon backed by the guest payload.
2. Tap it. Sileo starts inside the host process; packages install into the
   emulated rootless prefix.
3. Diagnostics are appended to `kagura.log` in the app's `tmp` directory and
   mirrored to the unified log with the `[KGGuest]` tag.

### Environment

All runtime knobs use the `KAGURA_*` prefix. The previous `SBHOST_*` spelling is
still accepted as a fallback so existing scripts keep working. Useful ones:

| Variable | Meaning |
| --- | --- |
| `KAGURA_BOOTLOADER=1` | open Bootloader without holding the startup logo |
| `KAGURA_GUEST_AUTOLAUNCH=1` | start the guest immediately, without tapping the icon |
| `KAGURA_GUEST_TARGET=App.app:Container:Name` | select the guest to launch |
| `KAGURA_HOME=1` | boot straight into the SpringBoard-style home screen |
| `KAGURA_UI_PROBE=popupdump` | dump the guest view hierarchy after launch |
| `KAGURA_APT_PROBE="-y -f install"` | drive an apt operation in process |
| `KAGURA_EBLOG=<path>` | mirror exec-bridge diagnostics to a file |
| `KAGURA_SUPPRESS_GUEST_ANIMATIONS=1` | run guest transitions without animation (automatic for guests that declare multiple scenes) |
| `KAGURA_GUEST_ANIMATIONS=1` | keep guest animations even for a multi-scene guest |

## Packaging an IPA

```sh
./Tools/make-ipa.sh
```

This builds `Release`, removes the Debug-only pieces (`PlugIns/`, the probe
framework and the staging identity) and the bundled bootstrap, and writes an
**unsigned** `dist/KAGURA-<version>.ipa`. The bootstrap is left out because
redistributing it means redistributing all of its packages; users supply one
through the app-side import flow. AltStore, SideStore, Sideloadly and similar tools
re-sign it with your own certificate. `dist/altstore-source.example.json` is a
starting point for an AltStore/SideStore source.

## Signing identity

This source-distribution repository contains unsigned bundled Mach-O payloads,
including those inside the local package archives. Its published history has
also been rewritten to remove personal signing information. Re-sign payloads
with your own development identity before running them; this copy has not been
device-tested after signature removal. Packaging scripts accept `IDENTITY` or
`CODESIGN_IDENTITY` instead of a hard-coded developer identity.

KAGURA does not ship a signing key. Guest binaries are re-signed while they are
staged, so the device needs a development identity that you control:

- Debug builds look for `Resources/P12/devidentity.p12` as a development
  convenience. That directory is git-ignored; never commit a private key.
- Bootloader → Signing → Import p12 imports a personal identity. Its encrypted
  p12 and password are stored together in a device-only, when-unlocked Keychain
  item, not in Documents or preferences. Imported certificates must be valid,
  contain an RSA signing key, and match the host provisioning profile's team.
  Guest designated requirements are generated from the imported certificate.
  Importing a p12 does not renew provisioning or add entitlements.

## Bootstrap / firmware

`Resources/ProcursusBootstrap` is a rootless Procursus bootstrap and is not
committed (it is roughly 170 MB). Fetch or extract one before building:

```sh
./Tools/fetch-bootstrap.sh /path/to/bootstrap.tar.zst
# or
BOOTSTRAP_URL=https://example.invalid/bootstrap.tar.zst ./Tools/fetch-bootstrap.sh
```

`Tools/apt/package-apt.sh` converts the bootstrap's `apt`/`dpkg` binaries into
the in-process payload under `Resources/APTPayload`. Bundle the prepared runtime
with `Tools/make-firmware.py` and import it from Bootloader → Firmware.

## Security

KAGURA executes package scripts and third-party binaries inside its own process.
Installing a package is equivalent to running its maintainer scripts with the
app's privileges. Only add repositories and packages you trust. The guest is
sandboxed by iOS, but it is not a security boundary against the packages you
install.

## License

KAGURA is licensed under the GNU Affero General Public License v3.0 only
(`AGPL-3.0-only`). See [LICENSE](LICENSE) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Copyright (C) 2026 amania.
