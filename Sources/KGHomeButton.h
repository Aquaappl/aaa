#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/// Install the draggable virtual home button over the KAGURA home / guest.
/// One tap posts the existing return-home signal; a double tap posts the
/// existing app-switcher signal. Position is persisted per device.
void KGHomeButtonInstall(UIWindowScene *scene);

NS_ASSUME_NONNULL_END
