#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Bundle identifier of the bundled TweakSettings guest app.
extern NSString *const KGTweakSettingsBundleIdentifier;

/// Stage the bundled TweakSettings payload and mirror every installed
/// PreferenceBundles entry into the app's own bundle. The guest sandbox rejects
/// mmap() from the app-data bindfs tree, but permits code in its own app bundle.
void KGTweakSettingsStage(void);

/// Ensure the TweakSettings icon is present in the supplied home-screen state.
/// Existing pages/folders are preserved; only the dock is extended.
void KGTweakSettingsPlaceOnHome(NSString *statePath);

NS_ASSUME_NONNULL_END
