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
