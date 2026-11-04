#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Bundle identifier of the bundled TweakSettings guest app.
extern NSString *const KGTweakSettingsBundleIdentifier;

/// Stage the bundled TweakSettings payload and mirror every installed
/// PreferenceBundles entry into the app's own bundle. The guest sandbox rejects
/// mmap() from the app-data bindfs tree, but permits code in its own app bundle.
void KGTweakSettingsStage(void);

/// Refresh the guest-app-facing copy of the installed package tree inside a
/// staged settings guest app (TweakSettingsGuest.app or KAGURASettings.app):
/// preference bundles, the sibling adapter files their binaries were rewritten
/// to, and the runtime libraries dpkg says the bundles depend on. Everything is
/// copied from the bindfs package tree; the original files are never changed.
void KGTweakSettingsSyncGuestContent(NSString *appPath, NSString *bindfsRoot);

/// Ensure the TweakSettings icon is present in the supplied home-screen state.
/// Existing pages/folders are preserved; only the dock is extended.
void KGTweakSettingsPlaceOnHome(NSString *statePath);

#pragma mark - dpkg metadata helpers (unit-tested in Tools/tests/tweak-settings.m)

/// Parse a dpkg status file into @{package: [depends names]}. Versions and
/// alternatives are reduced to plain package names in declaration order.
NSDictionary<NSString *, NSArray<NSString *> *> *KGTweakSettingsParseStatus(NSString *statusPath);

/// Packages whose file list claims `<bundleName>.bundle` under
/// Library/PreferenceBundles, in info-directory scan order.
NSArray<NSString *> *KGTweakSettingsBundleOwnerPackages(NSString *infoDirectory, NSString *bundleName);

/// The owner package plus its transitive dpkg Depends closure, cycle-safe and
/// in stable discovery order. Unknown packages are ignored.
NSArray<NSString *> *KGTweakSettingsPackageClosure(
    NSDictionary<NSString *, NSArray<NSString *> *> *status, NSString *ownerPackage);

/// Package files under usr/lib that end in .dylib, as paths relative to the
/// bootstrap root (for example usr/lib/libprefs.dylib).
NSArray<NSString *> *KGTweakSettingsPackageBootstrapDylibs(NSString *infoDirectory, NSString *package);

/// Runtime libraries the given preference bundles need, per dpkg: the union of
/// the owner packages' usr/lib dylibs over each bundle's Depends closure.
NSArray<NSString *> *KGTweakSettingsSupportLibraries(NSString *dpkgDirectory,
    NSArray<NSString *> *bundleNames);

NS_ASSUME_NONNULL_END
