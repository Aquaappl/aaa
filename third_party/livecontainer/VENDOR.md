# Vendored: LiveContainer (subset)

- Source: https://github.com/LiveContainer/LiveContainer @ `f7965ef`
- litehook: https://github.com/LiveContainer/litehook @ `a7e9f59`
- License: AGPL-3.0-or-later (`LICENSE`; litehook: MIT, `litehook/LICENSE`). Escapist as a whole is
  therefore AGPL-3.0 (the repository's `LICENSE`).

The user allowed LiveContainer code to be used directly (2026-12-01). It provides the parts of
running another app inside an app extension that Escapist does not reimplement:

| Path | Used for |
|---|---|
| `LiveContainer/LCMachOUtils.*` | turning an executable into a loadable dylib, reading entitlements, checking signatures |
| `LiveContainer/utils.*`, `FoundationPrivate.h`, `UIKitPrivate.h` | private declarations, arm64 helpers |
| `LiveContainer/dyld_bypass_validation.*` | dyld mmap/fcntl lookups used by `Tweaks/Dyld.m` |
| `LiveContainer/Tweaks/Dyld.m` | `dlopen_nolock`, `jitless_hook_dlopen`, `bypass_linkedit_checks`, `performHookDyldApi`, dlsym rebinding |
| `LiveContainer/Tweaks/{NSUserDefaults,NSBundle+FixCydiaSubstrate}.m` | per-app preferences, `-[NSBundle initWithPathForMainBundle:]`. Escapist change: domains other than the app's own and `group.*` go to `lcSharedPreferencesHome` (rootfs/var/mobile) so tweak settings are shared between their settings app and SpringBoard |
| `LiveContainer/Tweaks/mach_excServer.*`, `libproc.h`, `proc_info.h` | exception server for the hardware-breakpoint dyld hooks |
| `litehook/` | global symbol rebinding (all of Escapist's guest hooks go through it) |
| `ZSign/` | signing Mach-O files with the user's certificate |
| `MultitaskSupport/UIKitPrivate+MultitaskSupport.h`, `UIKitHooks.m` | FrontBoard / scene-hosting private API |

## Changes

- `LiveContainer/LCBootstrapHelpers.{m,h}` (new file): `overwriteMainCFBundle`, `overwriteMainNSBundle`,
  `overwriteExecPath` and the dyld structs they use, copied unchanged from `LiveContainer/LCBootstrap.m`
  (which itself is not vendored: Escapist has its own guest bootstrap). Added `#include <assert.h>`.
- `LiveContainer/LCUtils.h` (new file): stand-in for LiveContainerSwiftUI's header. `LCMachOUtils.m`
  gets its own declarations (`PATCH_EXEC_RESULT_*`, `LCParseMachOCallback`) only through it, so it
  imports `LCMachOUtils.h`.
- `LiveContainer/LCSharedUtils.h` (new file): stand-in declaring the `LCSharedUtils` class the hooks
  import; the guest runtime implements it (`Sources/LiveProcess/main.m`).
- Removed after vendoring: `Tweaks/SecItem.m`, `Tweaks/NSFileManager+GuestHooks.m` (keychain groups and
  app groups are LiveContainer-specific; Escapist handles app groups itself).
- `MultitaskSupport/UIKitHooks.m` is vendored but not compiled.
- `Sources/Escapist/UI/EKSceneViewController.m` follows `AppSceneViewController.m`'s scene setup (not vendored as a file).
- Not vendored: LCBootstrap.m, LCSharedUtils.m (Escapist provides the few class methods the hooks
  call), the SwiftUI app, TweakLoader, SideStore support.
- `LiveContainer/Tweaks/Dyld.m`: `LCJitlessMmapFallback` — when set, `jitless_hook_mmap` calls it after a
  failed executable mapping instead of renaming the file into the extension's Documents. Escapist's
  `EKDyldMap.c` maps from an APFS clone in the extension's container, which is safe while other guest
  processes open the same file.
- `LiveContainer/Tweaks/Dyld.m`: `bypass_os_variant_has_internal_content` checks that `_internal_release_type`
  was found before reading or writing it (only the XCTestConfiguration half applies otherwise). Escapist
  calls it around loading its SpringBoard, which links SpringBoardHome.
- `LiveContainer/Tweaks/Dyld.m`: `LCSpoofProgramSDKVersion` (the SDK-version part of `DyldHooksInit`), and
  `initGuestSDKVersionInfo` returns false where it asserted (release builds drop asserts and would loop
  or read through NULL). Escapist reports a guest app's own SDK so UIKit gives it the design it was
  built for (Sileo and Zebra read `_badge` from tab bar buttons, which iOS 26's `_UITabButton` lacks).

ZSign file writes and appends report buffered errors from fclose.
