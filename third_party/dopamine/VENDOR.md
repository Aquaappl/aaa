# Dopamine's UI (the loader's look)

From [opa334/Dopamine](https://github.com/opa334/Dopamine) at commit 5b1d2c1c3bf5, MIT (LICENSE.md;
the UI is by tomt000 and others, see Credits.plist). Taken from `Application/Dopamine`:

- `UI/`: DOGlobalAppearance, DOHeaderView, DOJailbreakButton, DOMainViewController, DONavigationController,
  DOUIManager, ActionMenu/, Log/, Themes/, Transition/, Settings/ (settings, credits, licenses, cells,
  DOPSListController, DOPSListItemsController), and from elsewhere UIImage+Blur and DOPreferenceManager.
- `Preferences.framework/`: Dopamine's headers and link stub for iOS's private Preferences framework.
- `Resources/`: the theme backgrounds, Loading and alpha-gradient images, en/ja Localizable.strings.
  LICENSE_*.md are the licenses the licenses screen shows (copies of Dopamine's, LiveContainer's, zstd's).

Not taken: exploits, the jailbreak itself, updates, package manager picker, boot logo, app icons, the
Dopamine logo. Dopamine's backend classes the UI talks to are Escapist's stand-ins in
`Sources/Escapist/UI/Loader` (DOEnvironmentManager, DOJailbreaker, DOSceneDelegate), answered from Escapist.

## Changes (each also marked "Escapist:" in the code)

- DOMainViewController: the header shows "Escapist" (EKLoaderTitleImage) and Escapist's credits line; the
  button imports the certificate first, then installs ("jailbreak" = install OwnGoal Stripe), then shows
  Installed; `refreshJailbreakButton`; no contiguous mapping workaround, no update button, no simulator;
  fadeToBlack once per screen (not per process); errors close with a relaunch instead of reboot/exit.
- DOJailbreakButton: no package manager picker; the title while running is Escapist_Status_Installing.
- DOUIManager: no GitHub update check, no package manager list; the log lines come from EKInstaller.
- DOActionMenuView: `reloadEnabledStates`.
- DOLogCrashViewController: rebuilds the loader instead of exit(0) (Escapist runs every program).
- DOSettingsController: Escapist's settings (tweaks, verbose logs) and actions (certificate, .deb/.ipa,
  wallpaper, logs, uninstall) in place of Dopamine's; theme as before (no alternate app icons).
- DOCreditsViewController / Credits.plist: Escapist's title and credits (Dopamine's UI people kept).
- DOLicenseViewController: the licenses Escapist ships.
- DOPreferenceManager: Library/Preferences/org.aquaappl.escapist.loader.plist.
- Localizable.strings: Escapist_* strings appended.
- DONavigationController: the panel frame is centred in the bounds of the view that holds the child and
  re-applied after layout (`ek_frameForViewController:inBounds:`); on iOS 26+ the settings were off-centre.
- DOModalTransitionPush / DOModalTransitionScale: set the incoming view's frame from the above.
- DOActionMenuButton: titles shrink to fit (`layoutSubviews`) instead of being clipped.
- DOPSListItemsController makeHeader / DOHeaderCell / DOCreditsCell: labels are width-bounded and shrink.
- DOLicenseViewController: bottom inset for the license text.
- Localizable.strings: Escapist_Phase_* (the install's phase headlines).

- `UI/Settings/DOSettingsController.m`: a "Rootless Packages" switch under Tweak Injection (Escapist's
  `EKLoaderActions rootlessPackagesEnabled`), with a footer; strings `Escapist_Rootless_Packages(_Footer)`
  added to `Resources/{en,ja}.lproj/Localizable.strings`.
- `UI/DOMainViewController.m`: an "Install a .deb or .ipa" action above Credits in the front page's menu
  (`EKLoaderActions importPackagesFrom:`), enabled once installed; the same button is gone from Settings.
- `UI/Settings/DOSettingsController.m`: switching Rootless Packages shows an alert to reopen Sileo / Zebra
  (string `Escapist_Rootless_Packages_Restart`).
- `Escapist_Rootless_Packages_Footer`: says that Sileo and Zebra need reopening after switching.
- `UI/DOMainViewController.m` and `UI/Settings/DOSettingsController.m` display one result per
  imported file from EKLoaderActions. Both Japanese and English import labels include .tipa.
- `UI/DOMainViewController.m` opens home and per-app preferences through EKLoaderActions.

The six loader actions share the previous five rows’ height budget, with a 44 pt minimum. DOMainViewController gives the stack more vertical room for the subtitle and install button.
