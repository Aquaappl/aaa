#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/// Legacy entry point kept for ABI compatibility. The button lives in its own
/// pass-through window now; see KGHomeButtonInstallInView.
void KGHomeButtonInstall(UIWindowScene *scene);

/// Install the draggable virtual home button in its own dedicated pass-through
/// window (pass the home window or its root view; only its scene is used). The
/// dedicated window survives home-page rebuilds that buried the in-view button,
/// and never raises the home window's level, which stopped guest rendering.
/// Touches outside the button fall through. Activation uses the button's own
/// touch delivery — this host does not fire UIControl targets for standalone
/// windows. One tap posts the existing return-home signal. Position is
/// persisted per device.
void KGHomeButtonInstallInView(UIView *container);

NS_ASSUME_NONNULL_END
