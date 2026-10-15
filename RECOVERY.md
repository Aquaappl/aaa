# Device project recovery

The original working source was stored under a temporary OpenCode directory and is currently missing. Do not overwrite `SBHost_sim`: it is a different, older project.

Preserved locally in `recovery/`:
- `SBHost.app`: built device app copied from Xcode DerivedData.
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
Icon move (reorder) works via a custom long-press drag: native UIDragInteractions are stripped from the home view and a long-press gesture lifts/follows/drops the icon, applying `SBIconListModel removeIcon:` + `insertIcons:atIndex:options:`. Folder creation renders an `SBFolderIcon` but the hand-built `SBFolder` list rejects icons, so the folder is empty; it is gated behind `SBHOST_FOLDER_TEST=1` and a drop is otherwise a move. Next: LiveContainer port.

## Session 65 — Phase 2: LiveProcess.appex (separate-process guest)
Status: **extension works end-to-end; host-side scene hosting is blocked.**

Built:
- `LiveProcess/` — a new `LiveProcess.appex` app-extension target (`project.yml`), ported from LiveContainer's `LiveProcess/main.m`. It is an NSExtension using the `com.apple.ar.viewer` extension point plus `XPCService {_ProcessType: App}`, so it launches as a real app-like XPC service. It copies the `SileoPayload` shipped in the host bundle into its own container, writes `LCAppInfo.plist` with the guest's real SDK (`0x100400`, iOS 16.4) for the dyld SDK spoof, then calls the ported `LiveContainerMain` guest runtime (LCBootstrap + SBGuestDyldHooks + litehook + lc_stubs) to dlopen and run the real Sileo.
- Guest-side fix (`LiveProcess/main.m`): swizzle `+[UIApplication _wantsApplicationBehaviorAsExtension]` to return `YES`. This is what LiveContainer's TweakLoader injects into guests; without it UIKit runs the guest's UIApplication as a pure extension and skips the normal application/window lifecycle, so Sileo's `applicationDidFinishLaunching` aborts with `FeaturedViewController.swift:277: Fatal error: Invalid Storyboard` (it requires `UIApplication.shared.windows.first.rootViewController` to be a `UITabBarController`, which is loaded from `UIMainStoryboardFile=Main`). With the swizzle the guest survives.
- Guest stderr is teed into the unified log (`[SBHStderr]`) and diagnostics go to `[SBHGuest]` (public `os_log`) so they are readable from `idevicesyslog`.
- `Sources/GuestHost.{h,m}` — host-side controller (ported from LiveContainer's `MultitaskSupport/AppSceneViewController.m`): spawns the extension via `NSExtension beginExtensionRequestWithInputItems:`, gets the child pid, and attempts to host the guest's UIApplication scene fullscreen via `_UISceneHostingControllerAdvancedConfiguration` + `_UISceneHostingController`. It owns a fullscreen guest `UIWindow`, a home-indicator overlay that calls `returnHome` (hides the guest window, keeps the process alive), and `terminateGuest`.
- `Sources/main.m` — added a tap gesture on the home view that launches/resumes the guest when the tapped icon is Sileo, plus `SBHOST_GUEST_AUTOLAUNCH` for headless testing; added the `NSExtension`/`SBHGuestHost` wiring.

Provisioning: the host signs with `YOUR_PROVISIONING_PROFILE` (manual, explicit `com.test.sbhost`). The extension (`com.test.sbhost.LiveProcess`) is covered by the Xcode-managed wildcard profile `iOS Team Provisioning Profile: *` (`YOUR_TEAM_ID.*`), so the extension target uses `CODE_SIGN_STYLE=Automatic` while the host stays manual; `xcodebuild -allowProvisioningUpdates` is required.

Verified on device (iPhone 16e, iOS 27, build 24A5390f):
- `LiveProcess.appex` is embedded and signed (wildcard profile, `get-task-allow`).
- Spawn: `SBHOST_EXT_TEST=1` → `extension=… error=(nil)`, `request uuid=… pid=<child>`; the device log shows `runningboardd` launching `xpcservice<com.test.sbhost.LiveProcess…>` and `PlugInKit` "Bootstrap complete".
- Guest run: `payload: copied`, `guest=Sileo sdk=0x100400`, `sdk-spoof: spoof=0x100400 program_sdk_at_least=1 get_program_sdk_version=1`, `[LCBootstrap] loaded bundle`, `[LCBootstrap] jumping to main`, and the extension process stays alive (amfid validates the copied Sileo/liblzma/libzstd).

Blocker (not resolved): **hosting the guest's scene hangs.** `_UISceneHostingControllerAdvancedConfiguration -initWithProcessIdentity:` (and the legacy `_UISceneHostingController -initWithProcessIdentity:sceneSpecification:`, and `FBProcessManager -registerProcessForAuditToken:`) block permanently in a synchronous `BoardServices` call (main thread sampled in `BoardServices+0x460a0` waiting in `mach_msg`; still blocked after 40 s). This reproduces:
- in the full SpringBoard-replica host, in `SBHOST_MINIMAL` (plain app, no SpringBoard loaded), on the main thread and off it,
- with the real `RBSProcessHandle` identity, with `RBSProcessIdentity identityForEmbeddedApplicationIdentifier:` (which returns `app<com.test.sbhost.LiveProcess((null))>` without hanging), with and without `registerProcessForAuditToken:`,
- after removing `BSServiceDomains` from the host `AppInfo.plist` (i.e. not a conflict with the host claiming to be the frontboard system service).
RBS itself works in the host (`runningboardd` handshake succeeds, guest handles resolve). The remaining suspect is the FrontBoard scene-hosting service path, which the host process cannot complete. This is a concrete environmental blocker; the guest scene is never created, so no fullscreen guest UI is shown yet and the home-overlay/resume behaviour, while implemented, is untested.

Host env for the guest path: `SBHOST_SHOW=1 SBHOST_FIXBUNDLE=1 SBHOST_FAKEFS=/var/mobile/Library/SpringBoard,/Applications SBHOST_SBHOME=1 SBHOST_NATIVE_ICON_CONTROLLER=1` plus `SBHOST_GUEST_AUTOLAUNCH=1` (headless) or tap the Sileo icon. Build outside `Documents` with `-derivedDataPath` (e.g. `/private/var/folders/.../sbhost-local-build`).

Not done / limitations: compression libs in the payload are stubs (no package operations); the extension links the no-op `lc_stubs.m` guest hooks (not the full TweakLoader `UIKit+GuestHooks`); no packaging/deb work.

