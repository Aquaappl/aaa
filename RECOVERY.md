# Device project recovery

The original working source was stored under a temporary OpenCode directory and is currently missing. Do not overwrite `SBHost_sim`: it is a different, older project.

Preserved locally in `recovery/`:
- `KAGURA.app`: built device app copied from Xcode DerivedData.
- `main.o`: compiled device object file.
- `opencode-history.db`: consistent SQLite backup of OpenCode history. Contains private conversation data; do not publish.
- `session-parts.jsonl`: recovered session records.
- `source-history/`: 304 successful edit diffs and file read records associated with the missing project.

`Sources/main.m` has been reconstructed from the session's successful edits and read records. It is a recovery candidate, not byte-for-byte verified against the missing original. Manual `SBIconView` creation, tinting, and `addSubview` injection are removed from the active scene path; the target goes through FakeFS `IconState` -> local application-info provider -> `SBHIconRepository` -> `SBIconModel` -> stock Dock list. Device logs before the restart confirmed this generated an `SBIconView` for the Sileo `SBHApplicationIcon`, but its native `SBIconImageView.image` remained nil. The virtual `/Applications/Sileo.app` path is maintained in FakeFS; for the next image test, the proxy's `bundleURL` and `_LSBoundIconInfo.resourcesDirectoryURL` have been switched to the physical app copy inside the host container because CoreUI/NSBundle may bypass the Objective-C FakeFS swizzles.

The first post-recovery build found ordinary reconstruction errors (duplicate delegate/domain-hook blocks, missing forward declaration, one missing model variable, a stale `_t0` name, and the generated MIG request-union spelling). Those are now corrected in the persistent source. Xcode 27.1 also stalled during project discovery in `NSFileCoordinator`/CoreDevice; the project file itself passes `plutil -lint`, and XcodeGen regenerates it. A build of a local temp copy is running; do not claim a successful build until that run completes.

Recovery continuation: `Sources/main.m` has been reconstructed in the persistent project from the OpenCode session records. The active Dock path no longer constructs/tints/adds an `SBIconView`; it inserts the repository's `SBHApplicationIcon` into the dock model and relies on SpringBoard's `SBIconListView` provider. Latest pre-restart device observations showed the correct Sileo app identity and an automatically positioned `SBIconView`, but the native `SBIconImageView.image` was nil. Source recovery is imperfect until the copy builds; the app bundle, object, session DB, and replay diffs remain in `recovery/`.

Keep `recovery/` private; it includes a large OpenCode database backup, session data, built app, and object file. Keep the installed device app intact during recovery.

## Session 63 update
The native path now renders the Sileo artwork. `SBIconController` initialises successfully (tolerant stand-ins for analyticsClient/lockScreenCoordinator), its `SBHIconManager -iconImageCache` is handed to the stock `SBDockIconListView`, and the `SBHIconImageCache` image accessors are seamed to serve Sileo's image. Device screenshot confirms the real Sileo icon in the native Dock, with no manual `SBIconView` creation.

## Session 63 update 2
The Dock icon renders the normal Sileo artwork (opaque) on a gradient wallpaper. The iOS 26/27 Clear (Liquid Glass) icon look was investigated but not achievable in this host: `-[SBIconImageView shouldHaveGlass]` is 0 in this SpringBoardHome build, so no backdrop-sampling glass layer is created for icons (only the Dock's own glass samples the backdrop). Clear style override and glass-group forcing were removed; icon image cache supply, squircle mask and the configuration-time hook remain.

## Session 64 update
Icon move (reorder) works via a custom long-press drag: native UIDragInteractions are stripped from the home view and a long-press gesture lifts/follows/drops the icon, applying `SBIconListModel removeIcon:` + `insertIcons:atIndex:options:`. Folder creation renders an `SBFolderIcon` but the hand-built `SBFolder` list rejects icons, so the folder is empty; it is gated behind `KAGURA_FOLDER_TEST=1` and a drop is otherwise a move. Next: LiveContainer port.

## Session 65 — Phase 2: LiveProcess.appex (separate-process guest)
Status: **extension works end-to-end; host-side scene hosting is blocked.**

Built:
- `LiveProcess/` — a new `LiveProcess.appex` app-extension target (`project.yml`), ported from LiveContainer's `LiveProcess/main.m`. It is an NSExtension using the `com.apple.ar.viewer` extension point plus `XPCService {_ProcessType: App}`, so it launches as a real app-like XPC service. It copies the `SileoPayload` shipped in the host bundle into its own container, writes `LCAppInfo.plist` with the guest's real SDK (`0x100400`, iOS 16.4) for the dyld SDK spoof, then calls the ported `LiveContainerMain` guest runtime (LCBootstrap + SBGuestDyldHooks + litehook + lc_stubs) to dlopen and run the real Sileo.
- Guest-side fix (`LiveProcess/main.m`): swizzle `+[UIApplication _wantsApplicationBehaviorAsExtension]` to return `YES`. This is what LiveContainer's TweakLoader injects into guests; without it UIKit runs the guest's UIApplication as a pure extension and skips the normal application/window lifecycle, so Sileo's `applicationDidFinishLaunching` aborts with `FeaturedViewController.swift:277: Fatal error: Invalid Storyboard` (it requires `UIApplication.shared.windows.first.rootViewController` to be a `UITabBarController`, which is loaded from `UIMainStoryboardFile=Main`). With the swizzle the guest survives.
- Guest stderr is teed into the unified log (`[SBHStderr]`) and diagnostics go to `[SBHGuest]` (public `os_log`) so they are readable from `idevicesyslog`.
- `Sources/GuestHost.{h,m}` — host-side controller (ported from LiveContainer's `MultitaskSupport/AppSceneViewController.m`): spawns the extension via `NSExtension beginExtensionRequestWithInputItems:`, gets the child pid, and attempts to host the guest's UIApplication scene fullscreen via `_UISceneHostingControllerAdvancedConfiguration` + `_UISceneHostingController`. It owns a fullscreen guest `UIWindow`, a home-indicator overlay that calls `returnHome` (hides the guest window, keeps the process alive), and `terminateGuest`.
- `Sources/main.m` — added a tap gesture on the home view that launches/resumes the guest when the tapped icon is Sileo, plus `KAGURA_GUEST_AUTOLAUNCH` for headless testing; added the `NSExtension`/`SBHGuestHost` wiring.

Provisioning: supply your own development team through `KAGURA_TEAM_ID` and use the signing settings in `project.yml`. Run `xcodebuild -allowProvisioningUpdates` when Xcode needs to manage provisioning profiles. Do not commit personal signing identities or provisioning profiles.

Verified on device (iPhone 16e, iOS 27, build 24A5390f):
- `LiveProcess.appex` is embedded and signed (wildcard profile, `get-task-allow`).
- Spawn: `KAGURA_EXT_TEST=1` → `extension=… error=(nil)`, `request uuid=… pid=<child>`; the device log shows `runningboardd` launching `xpcservice<jp.amania.kagura.LiveProcess…>` and `PlugInKit` "Bootstrap complete".
- Guest run: `payload: copied`, `guest=Sileo sdk=0x100400`, `sdk-spoof: spoof=0x100400 program_sdk_at_least=1 get_program_sdk_version=1`, `[LCBootstrap] loaded bundle`, `[LCBootstrap] jumping to main`, and the extension process stays alive (amfid validates the copied Sileo/liblzma/libzstd).

Blocker (not resolved): **hosting the guest's scene hangs.** `_UISceneHostingControllerAdvancedConfiguration -initWithProcessIdentity:` (and the legacy `_UISceneHostingController -initWithProcessIdentity:sceneSpecification:`, and `FBProcessManager -registerProcessForAuditToken:`) block permanently in a synchronous `BoardServices` call (main thread sampled in `BoardServices+0x460a0` waiting in `mach_msg`; still blocked after 40 s). This reproduces:
- in the full SpringBoard-replica host, in `KAGURA_MINIMAL` (plain app, no SpringBoard loaded), on the main thread and off it,
- with the real `RBSProcessHandle` identity, with `RBSProcessIdentity identityForEmbeddedApplicationIdentifier:` (which returns `app<jp.amania.kagura.LiveProcess((null))>` without hanging), with and without `registerProcessForAuditToken:`,
- after removing `BSServiceDomains` from the host `AppInfo.plist` (i.e. not a conflict with the host claiming to be the frontboard system service).
RBS itself works in the host (`runningboardd` handshake succeeds, guest handles resolve). The remaining suspect is the FrontBoard scene-hosting service path, which the host process cannot complete. This is a concrete environmental blocker; the guest scene is never created, so no fullscreen guest UI is shown yet and the home-overlay/resume behaviour, while implemented, is untested.

Host env for the guest path: `KAGURA_SHOW=1 KAGURA_FIXBUNDLE=1 KAGURA_FAKEFS=/var/mobile/Library/SpringBoard,/Applications KAGURA_HOME=1 KAGURA_NATIVE_ICON_CONTROLLER=1` plus `KAGURA_GUEST_AUTOLAUNCH=1` (headless) or tap the Sileo icon. Build outside `Documents` with `-derivedDataPath` (e.g. `/private/var/folders/.../sbhost-local-build`).

Not done / limitations: compression libs in the payload are stubs (no package operations); the extension links the no-op `lc_stubs.m` guest hooks (not the full TweakLoader `UIKit+GuestHooks`); no packaging/deb work.

## Session 66 — Phase 2 root cause: frontboard workspace endpoint injection
The "BoardServices hang" is now fully explained. `GuestHost` runs a 12 s watchdog that calls
`dump_threads_pc()` (main.m) when the scene never appears; the dump gives the whole chain:

```
SBHost  -[SBHGuestHost setUpAppPresenterOffMain]
FrontBoard  -[FBProcessManager registerProcessForAuditToken:]
FrontBoard  -[FBProcessManager _reallyRegisterProcessForHandle:]
FrontBoard  -[FBProcessManager _bootstrapProcessWithHandle:synchronously:error:]
FrontBoard  -[FBProcess bootstrapWithDelegate:] / -[FBProcess _bootstrapAndExec]
FrontBoard  -[FBWorkspace _noteProcessBootstrapped:withHandle:assertion:outgoingEndpointPromise:]
FrontBoard  -[FBWorkspaceDomain endpointInjectorTargetingProcess:]
FrontBoard  -[FBWorkspaceDomain _listenerEndpoint]
BoardServices  -[BSServiceConnectionListener endpoint] + 176
BoardServices  +[BSServiceConnectionEndpoint _endpointForDomain:service:instance:] + 1152  <- brk #1 (assert)
```

`_endpointForDomain:service:instance:` traps on its "no endpoint found for domain/service/instance"
assert. The lookup fails because the host's `AppInfo.plist` declares `com.apple.frontboard` in
`BSServiceDomains` with a local mach name (`jp.amania.kagura.frontboard`): that declaration is what
lets the in-process SpringBoard replica create its own listeners (with *no* domains declared,
`SBIconController`'s widget-metrics listener traps in
`+[BSServiceConnectionListener _listenerWithManager:configuration:handler:]` and the app is killed
by the `scene-create` watchdog — verified crash report `SBHost-…093634.ips`), but it also replaces
the system domain resolution for that domain, so FrontBoard's workspace-endpoint injection can no
longer resolve the endpoint it needs. Details that matter for anyone revisiting this:

- The failing call is a *direct* (non-`objc_msgSend`) call inside BoardServices, so swizzling
  `+[_endpointForDomain:service:instance:]` / `-[BSServiceConnectionListener endpoint]` never fires
  (`[swzc] NO method …` — those selectors are not ObjC methods on the runtime class).
- The trap is not delivered to the host's `EXC_MASK_BREAKPOINT` port here (no `[exc] BRK` line); the
  thread sits at the `brk`, which is why a sampler reports `BoardServices+0x460a0` forever.
- `KAGURA_EP_REAL_FB=1` (redirect frontboard lookups to `com.apple.frontboard.systemappservices`)
  and `KAGURA_SKIP_RBS_REGISTER=1` were both tried on device; neither unblocks it.
- Removing `BSServiceDomains` entirely breaks the replica (see above), so the two requirements
  conflict inside one process.

Conclusion: cross-process scene hosting is not reachable from this sideloaded host. The Phase 2
code stays in the tree (`LiveProcess/`, `Sources/GuestHost.{h,m}`, host plist wiring) but is opt-in;
the working path is Phase 3 below.

## Session 66 — Phase 3: in-process guest UI (the working path)
The in-process path is the default for the Sileo icon tap (`KAGURA_GUEST_APEX=1` selects the blocked
Phase 2 appex path instead). The guest is loaded by the same `LCBootstrap` code as Phase 1; instead
of jumping into its `main()`, `invokeAppMain` calls `SBHGuestUIDriverStart(bundle, appName)` (in
`Sources/LC/LCGuestUI.m`), which:

1. finds the guest's `UIApplicationDelegate` (`Sileo.SileoAppDelegate` by name, then an image scan
   for classes whose image is the guest executable),
2. builds the window from the guest's `UIMainStoryboardFile` (`Main`) — Sileo's delegate asserts the
   storyboard's `UITabBarController` exists before it runs,
3. attaches that window to the host's `UIWindowScene` (`UIWindowLevelNormal + 100`) and calls
   `willFinishLaunching` → `didFinishLaunchingWithOptions` → `applicationDidFinishLaunching` →
   `applicationDidBecomeActive` on the guest delegate,
4. installs the home-bar overlay (`UIWindowLevelAlert + 10`): a 140×6 bar with a 44 pt touch target
   whose `hitTest:` lets every other touch fall through to the guest. Tapping it hides the guest
   window and re-keys the host home window; tapping the Sileo icon again just shows the guest window
   again — the guest keeps running in-process, so its state survives,
5. forwards the host delegate's lifecycle notifications (`didBecomeActive`, `willResignActive`,
   `didEnterBackground`, `willEnterForeground`) to the guest delegate.

Two guest/host compatibility hooks were needed (both in `LCGuestUI.m`, installed when the driver
starts):
- `-[UIApplication windows]` reports the guest window (then the overlay) first: Sileo's
  `FeaturedViewController.windowCheck()` asserts
  `UIApplication.shared.windows.first?.rootViewController as? UITabBarController` and calls
  `fatalError("Invalid Storyboard")` otherwise; in this host the SpringBoard replica's window would
  be first. It also keeps Sileo's theme observer from iterating the host's windows.
- `-valueForUndefinedKey:` returns nil (logged) and `-[NSException raise]` logs its reason. Sileo's
  tab-bar code reads `_badge` from `_UITabButton` via KVC; that private ivar no longer exists on
  iOS 27, so the `NSUnknownKeyException` aborted the whole host (`SBHost-…101754.ips`).

Device evidence (iPhone 16e, iOS 27, 24A5390f; `KAGURA_GUEST_AUTOLAUNCH=1 KAGURA_GUEST_AUTOSEQ=1`):
`driver: found Sileo.SileoAppDelegate`, `driver: storyboard=Main root=Sileo.TabBarController`,
`driver: applicationDidFinishLaunching ok`, `driver: guest UI up window=… root=Sileo.TabBarController`;
the autosequence then captures `seq1_guest.png` (real Sileo Featured tab, fullscreen),
`seq2_home.png` (SpringBoard replica home after tapping the overlay) and `seq3_resume.png` (Sileo
back with its state intact), and the host process stays alive (`kvc-guard: _UITabButton
-valueForUndefinedKey:_badge -> nil` is the only KVC complaint).

Known limitations of this path: the guest runs inside the host process, so it shares `UIApplication`
and `Bundle.main` (the host swaps the main bundle to the guest, as in Phase 1), it cannot be
backgrounded by the system while hidden, and package installs still cannot work (no dpkg/root;
Sileo itself reports "パッケージを利用できません" / Installation Error, which is its normal
behaviour on a non-jailbroken device). The appex path in `GuestHost.m` remains for reference.

Transitions (Session 66 follow-up): opening the guest zooms its window from the tapped icon's frame
(scale + corner-radius morph with a spring, icon fades out), closing shrinks it back into the icon
and bounces the icon, and the home-bar overlay fades in/out with the guest. A tap first gives the
icon a short press effect while the guest loads (the dlopen blocks the main thread for ~1 s).
`KAGURA_ANIM_SLOW=1` stretches the durations so the transition can be captured mid-flight; a plain
launch (no mode env) defaults to the replica home so the whole flow can be driven from the device.




## Session 67 — replica status bar + durable workspace
### Replica status bar (home screen)
`Sources/SBHStatusBar.{h,m}`:
- `SBHStatusBarHostVC` is the root view controller of the host's home windows and returns
  `prefersStatusBarHidden = YES`, so the *system* status bar is hidden on the home screen. The guest
  keeps the system bar because its window is key while Sileo is on screen.
- `SBHReplicaStatusBar` draws the SpringBoard-style bar at the top of the home view: time (left,
  `NSDateFormatter` short style, follows the 12/24-hour setting), cellular bars, Wi-Fi and battery
  (right). Battery data comes from `UIDevice` battery monitoring (level, charging state — green plus
  a bolt while charging); the network icons come from `getifaddrs()` (an up `en*` / `pdp_ip*`
  interface carrying IPv4). It refreshes every second and never takes touches.

Two crashes were hit and fixed while bringing this up (each aborted the whole app):
- `nw_path_monitor_t` was held in an `assign` property, so ARC released the freshly created monitor
  and the next call SIGSEGV'd inside `nw_path_monitor_set_update_handler`
  (`SBHost-…120125.ips`). The Network.framework monitor was dropped entirely for `getifaddrs()`.
- `SBHReplicaStatusBar` installation is now wrapped in `@try` so a status-bar problem can never take
  the home down.
Verified on device: the home shows only the replica bar (time / cellular / Wi-Fi / battery, charging)
and the guest shows Sileo fullscreen with the system bar plus the home-bar overlay.

### Durable workspace (after a server restart wiped the temp directory)
The working copy and build output now live outside iCloud under `~/Library/Developer/`:
- `sbhost-src` — git working copy (sources, Sileo payload, DerivedData). Build with
  `xcodegen generate && xcodebuild -project KAGURA.xcodeproj -scheme KAGURA -configuration Debug \
  -destination id=<UDID> -derivedDataPath DerivedData -allowProvisioningUpdates build`.
- `sbhost-backup.git` — bare repo used as a `git push` backup target.
- `sbhost-evidence/` — device screenshots, crash logs and the payload recovered from the device.
The Documents copy is iCloud-managed: after a reboot its files can be "dataless" and reads stall
("Operation canceled"), which also makes `git` hang. `killall bird` plus a direct read
(`cat file > /dev/null`) materialises files one by one; `brctl download` alone was not enough on a
slow link. The Sileo payload can be recovered from the device instead of iCloud with
`devicectl device copy from --domain-type appDataContainer --source Documents/Applications`.
Signing from the agent's background session fails with `errSecInternalComponent` because the login
keychain is only unlocked in the GUI session; `security unlock-keychain -p …` followed by
`security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k …` unlocks it for the
background session too.

## Session 67 (cont.) — tap handling, home-bar overlay, replica status bar verified
Icon taps (the Sileo icon on the home):
- The first attempt used `-hitTest:` on the home view; SpringBoard's icon views do not take touches
  that way, so taps were missed. It was replaced by a geometry walk over the view tree
  (`sbh_iconview_at`, ±10pt slop).
- On device that still only worked *around* the icons: the touch at an icon's centre is delivered to
  the `SBIconView` itself (`hit=SBIconView underHv=1`) and the tap recogniser on the home view does
  not win there. Every `SBIconView` now gets its own `SBHIconTapGesture` (installed by a
  `didMoveToWindow` hook plus sweeps at 2…10s), which calls `sbhIconTap:` → `SBHGuestInProcLaunchOrResume`
  with the tapped icon as the animation origin. Verified on device by the user.
Home-bar overlay:
- It used to be a **full-screen** window at `UIWindowLevelAlert+10` whose pass-through `hitTest:`
  did not work: it swallowed every touch, so the guest UI was dead and only the bar area reacted.
  It is now a **small window covering only the home-indicator strip** (full width × 34pt at the
  bottom, i.e. below the guest's own tab bar), with the 140×6 bar drawn inside it.
- `KAGURA_BAR_DEBUG=1` tints that strip red; `KAGURA_ICON_DEBUG=1` tints each icon's hit rect;
  `KAGURA_TAP_AT="x,y"` runs the tap path at a point without a device tap; `KAGURA_DUMP_ICONVIEWS=1`
  logs every icon view (frame, bundle id, hit view, whether it is under the gesture view).

## Session 68 — app switcher sheet + Procursus bootstrap
### App switcher (home bar double-tap)
The bar (single tap = home) now also opens an app switcher on double tap: a
`UISheetPresentationController` sheet (medium/large detents) containing a table list of the running
guest(s) — icon, name, state ("実行中"/"バックグラウンド"), tap to bring it forward, swipe to send it
to the background, Done to dismiss. The bar/switcher windows are created when the home is built and
only shown later, because windows created long after launch never render in this host.

### Procursus bootstrap
Goal: make Sileo see a real Procursus (rootless) bootstrap and use its tools.
- The bootstrap (`https://apt.procurs.us/bootstraps/1900/bootstrap-iphoneos-arm64.tar.zst`, 19.8MB →
  111MB) is deployed **inside the app bundle** as `Resources/ProcursusBootstrap` (git-ignored) and
  linked into the fakefs at `<container>/Documents/fakefs/var/jb` on launch. It cannot live only in
  the data container: devicectl reinstalls recreate that container, which silently lost it.
  Absolute `/var/jb` symlinks were rewritten to relative ones and symlinks dereferenced for the
  upload (devicectl refuses `..` in link targets).
- Detection markers: `.procursus_strapped` (rootless) and `.installed_dopamine` (Procursus
  bootstrap) — Sileo checks both with `URL(...).exists` before it will use `/var/jb` paths.
- Fixes needed for the fakefs to work at all (both silent before):
  1. `sbh_fakefs_init` is a constructor and ran before main() applied the default `KAGURA_FAKEFS`,
     so the prefix list was empty (`prefixes=0`). It is now called again after the env is final.
  2. The mapping check used `r_fstatat`, which never resolves on this OS (`real fstatat = 0x0`), so
     `sbh_fake` always fell back to the real path. It now probes with the dlsym-resolved `stat`.
- The `__interpose` table in main.m is not applied by dyld for the main executable, so the common C
  file APIs (`stat`, `lstat`, `access`, `fopen`, `open`, `openat`, `unlink`, `mkdir`, `opendir`,
  `readlink`) are now rebound explicitly with **litehook** (fishhook cannot handle chained fixups and
  returned 0). `-[NSURL checkResourceIsReachableAndReturnError:]` is swizzled too.
- Sileo spawns its tools through `posix_spawn`; that call is intercepted with litehook and rewritten:
  `/var/jb/<x>` → `<fakefs>/var/jb/<x>`, `DPKG_ADMINDIR`/`PATH` pointed at the mapped prefix, and the
  "run as root" persona attributes dropped (a sandboxed app cannot take uid 0).
- **Result / hard blocker**: with the fixes above Sileo *does* detect the bootstrap (the log shows
  `[fs] map /var/jb/.installed_dopamine` and `/var/jb/.procursus_strapped`), but every spawned tool
  fails with **`status=1` (EPERM)** — the iOS sandbox does not allow a sideloaded app to execute
  other binaries. `rm/mkdir/chown/chmod/dpkg/apt` therefore cannot run, so package installation does
  not work. Running the tools in-process (dylib-ifying `dpkg` and calling its `main()`, the same
  trick used for Sileo itself) is the only remaining route; maintainer scripts that need `/bin/sh`
  would still fail. This is documented as a sandbox limitation, not a missing feature.

## Session 69 — linux-support PoC state (busybox run blocked)
The PoC reaches `SBHShowLaunchPlaceholder` and dies during the guest-stack argv copy
(`+[SBHLinuxRuntime launch:argv:envp:onOutput:]` → `_platform_memmove` SIGBUS at the mapping tail).
Root cause chain:
1. The argv/stack block was placed past the ELF span but the allocation only covered `span+0x1000`
   (fixed: `span+0x40000+0x1000`).
2. After that fix the run still died before `SBHAnimateGuestIn`; the placeholder window was created
   but its content is only populated at show time, and `guest_trampoline` switches sp to the guest
   stack via inline asm — the exact crash point needs a debugger run (`KAGURA_WAIT_DEBUG=1` +
   lldb) because the app dies before writing the post-entry log lines.
Next step: attach lldb at the trampoline and single-step into busybox `_start` to see whether the
svc exception port fires (the EXC_MASK_SOFTWARE port is installed on the process, and the Mach
reply path was verified to work in isolation).

## Session 70 — P0 findings: guest display/input backend re-design (base HEAD 47a5f5e)

Four measurements were taken before starting the Apex promotion work. Code changes: probes only
(`KAGURA_UI_PROBE=hostfield|scenediag`, probe scheduling from the home bar, no behaviour change).

1. **System keyboard is dead in the HOST process, for every window.**
   A plain `UITextField` added to the host's own window (no guest involved) focuses
   (`accepted=1 first=1`) and then the whole process stops: the 1.5 s follow-up block never runs,
   the home-screen `[auto-observe]` main-queue timers stop, and even the utility-queue
   `main-queue-watch` timer freezes. This is the same FrontBoard family seen with guest windows
   (`FrontBoard+0x3577c` ulock wait), i.e. the keyboard-show request itself enters the synchronous
   scene update that never completes in this replica host.
   Consequence: the system keyboard cannot be brought back by fixing guest windows alone; only a
   real app process (Apex/extension) can host one.

2. **The scene has no keyboard-delegate API at all.**
   `_keyboardSceneDelegate` does not exist on `UIWindowScene` on iOS 27.0.1
   (`respondsToSelector` = 0; no such ivar in the class chain), and `UIKeyboardImpl.activeInstance`
   is nil (`visible=0 onScreen=0`) — no keyboard was ever instantiated in the process. The earlier
   "delegate is nil" reading was wrong: there is no such member to query.

3. **The wedging call is confirmed inside UIKitCore.**
   `dladdr` on `UIKitCore+0x6a0940` resolves to UIKitCore with a redacted symbol (private). The
   entry-patch experiment (`KAGURA_PATCH_FB_UPDATE=1`, `litehook_hook_function` on that address)
   fails with `kr=2` (KERN_PROTECTION_FAILURE), so the shared-cache page cannot be made writable
   from here; this route is closed unless a different unprotect strategy is used.

4. **Apex reaches the hosting controller and blocks there.**
   With `KAGURA_GUEST_APEX=1` the extension request succeeds and the guest runs as a separate
   process (`guest spawned pid=4275` ≠ host 4267). Progress:
   `setUpAppPresenter start` → `got RBSProcessHandle` → `calling auditToken` →
   `got auditToken; registering with FBProcessManager` → **blocked** in
   `-[FBProcessManager registerProcessForAuditToken:]` (watchdog fires at 12 s).
   With `KAGURA_SKIP_RBS_REGISTER=1` + `KAGURA_IDENTITY_BY_BUNDLE=1` the next blocker is
   `_UISceneHostingControllerAdvancedConfiguration -initWithProcessIdentity:` (logged
   `got scene specification`, then watchdog).
   So the P1 work item is exactly here: get past `initWithProcessIdentity:` (or find the private
   configuration path that avoids the FB round trip), then wire presenter activate/deactivate.

Gate for P1 unchanged: presented scene within 12 s, no >250 ms main-thread block, home return and
re-show stable. The InProc path stays the default until P5.

## Session 71 — P1/P4/P5 outcome (backend re-design)

**P1 (Apex display): FAILED — environment blocker, precisely located.**
- `_UISceneHostingControllerAdvancedConfiguration -initWithProcessIdentity:` blocks in the
  FrontBoard/BSServiceConnection round trip (watchdog at 12 s; presenter thread stuck in the FB
  wait). The legacy init (`initWithProcessIdentity:sceneSpecification:`) blocks identically.
- `KAGURA_EP_REAL_FB=1` (redirect frontboard lookups to the real `frontboard.systemappservices`)
  does not unblock it — the sideloaded client is not answered by frontboardd either.
- `KAGURA_SKIP_RBS_REGISTER=1` + `KAGURA_IDENTITY_BY_BUNDLE=1` get past RBS/FBProcessManager but
  the hosting-controller init still hangs. This matches the session-66 conclusion: cross-process
  scene hosting is not reachable from this sideloaded host. P2/P3 (Apex input/lifecycle) are
  therefore gated off; no further time was spent there.

**P4 (InProc input cleanup): DONE (build 406-407).**
- Keyboard target resolution is first-responder-only; the "first text field in the hierarchy"
  fallback was removed (misdirected input). Missing responder ⇒ key dropped + one log line.
- Focus forcing from `h_sendEvent` was removed; guest text fields are covered by the
  `becomeFirstResponder` swizzle (which also shows the host keyboard). The terminal canvas tap
  still routes to NewTerm's key input via the isolated capability check (`SBHIsTerminalKeyInput`,
  the single class-name exception, commented as temporary).
- Return semantics split: text client ⇒ delegate `textFieldShouldReturn:` then resign + hide;
  terminal client ⇒ `\r`.
- Terminal keys added: Esc (`\x1b`), arrows (`\x1b[A/B/C/D`), Ctrl combos, long-press backspace
  repeat. Ignored (with log) for text clients.
- Layout: the guest root view gets `additionalSafeAreaInsets.bottom = 280` while the host keyboard
  is up (no synthetic keyboard notifications — they could re-enter the wedging path).
- Verified: NewTerm shell still types/executes (`echo shell-ok` twice), main queue `pending=0`.

**P5 (default switch): DONE as a flag, apex stays opt-in.**
- `KAGURA_GUEST_BACKEND=apex|inproc|auto` parsed in one place (`sbh_guest_backend_is_apex()`);
  `KAGURA_GUEST_APEX=1` kept as a legacy alias.
- `auto` resolves to inproc with a single explicit reason line (apex hangs — see P1), per the
  "no silent fallback" rule. Default remains inproc.

**Still open (documented, not attempted):** system keyboard/IME in the host process (impossible
here: the keyboard show request wedges the main thread for every window), Apex promotion until the
hosting-controller blocker is solved (needs an entitlement-valid FB client or a different hosting
API), and the remaining §4.4 niceties (selection handling, secure-field audit).

## Session 72 — native icon input

- Icon tap, long-press editing, drag and folders now use SpringBoardHome's own
  `SBIconTapGestureRecognizer`, `_editingModeGestureRecognizer` and drag
  interactions. The host no longer adds icon recognizers or a home-view
  long-press when the native route is available (`KAGURA_LEGACY_ICON_INPUT=1`
  keeps the old recognizers for comparison).
- The only guest boundary is `SBHIconManager`'s final
  `iconManager:launchIconForIconView:withActions:modifierFlags:` request. A
  forwarding delegate is installed after ABI validation; every other selector
  is forwarded to the original delegate unchanged, and unknown bundles return
  `NO` so native launch behavior stays intact.
- The remaining home-view tap recognizes only the host's bottom catalog
  controls; its delegate rejects icon touches and empty-home touches.
- Verified on device with SnowBoard + Cylinder + icon bridge loaded:
  `SBIconTapGestureRecognizer`/drag/long-press recognizers present,
  `host-gesture=0`, native `performTap` reaches the delegate and shows the
  guest (Tweak Settings). Physical tap/drag still require user verification.
# Native editing verification (2026-10-28)

The embedding host now handles `iconManagerEditingDidChange:` by applying the
manager's state to its existing root folder controller through ABI-checked native
APIs. No custom long-press recognizer or tweak-specific input policy was added.
Device diagnostics with the legacy image bridge and two selected tweaks verified
editing entry (`view=1 manager=1`) and exit (`view=0 manager=0`). This exercises
the native handler with a diagnostic recognizer reporting Began, not physical
touch injection. Physical long-press behavior is not independently verified.

Missing folder-background accessors have per-instance compatibility storage.
The previous backgroundView startup exception did not recur in these launches.
The unmasked icon image API exceptions and guest preference-cell crash remain
separate unresolved issues; this checkpoint does not claim full stability.

Host tests: 110 assertions pass. Device tweak dylib hashes (11 files) and
`.kagura_disabled` match the pre-stability backup. No theme/tweak package changes.
Local diagnostic logs and patch backup are outside the repository in the
approved temporary directory (`edit-final-test.log`, `edit-compat-checkpoint.patch`).
# Package-manager tweak lifecycle (2026-10-28)

`KGInstalledTweaks` reconciles rootful/rootless injection directories on home
startup. Installed package files take precedence over stale manually imported
copies with the same filename. Preparation runs the existing installer on a
separate generation, preserving package originals and preceding generations.
Source/filter/signing-context changes invalidate the receipt. Removed or failed
managed entries cannot silently fall back to an old imported copy. Disabled
state and injection filters still apply; this does not hot-load new hooks into
an already-running home process. Restart KAGURA after package operations.

The exec bridge backs up dpkg status before removing only field-identical
duplicate stanzas; conflicting versions/fields are never merged. Existing
duplicate registrations had prevented dpkg from parsing status. No capability
registrations were created by this repair.

Device validation: APT/dpkg installed Reborn 1.2.0 from Chariz, then reinstalled
the same version; both real transactions returned status 0. On restart the host
selected the prepared installed-package copy and dlopen succeeded. Semantic
status comparison showed only Reborn changed version; preferences and disabled
state matched their backups. This was the underlying APT/dpkg path, not an
automated Sileo GUI interaction. Arbitrary tweak compatibility is not implied.
