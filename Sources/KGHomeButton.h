#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/// Legacy entry point kept for ABI compatibility. The button is hosted inside
/// the home window now; see KGHomeButtonInstallInView.
void KGHomeButtonInstall(UIWindowScene *scene);

/// Install the draggable virtual home button as a subview of the given
/// container (pass the home window or its full-screen root view). A separate
/// UIWindow was proven to receive sendEvent: but never to deliver touches to
/// its UIControl/gesture targets in this host; the home window's pipeline is
/// known-good. One tap posts the existing return-home signal. Position is
/// persisted per device.
void KGHomeButtonInstallInView(UIView *container);

NS_ASSUME_NONNULL_END
