#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
/// Return YES only when the host handled this final application-launch request.
/// Returning NO preserves the original delegate's implementation.
typedef BOOL (^KGNativeIconLaunchHandler)(id manager, id iconView, id _Nullable actions, NSInteger modifierFlags);

/// Installs an instance-owned forwarding delegate after validating the runtime
/// launch protocol and delegate property ABI. Does not hook touches/gestures.
BOOL KGInstallNativeIconLaunchDelegate(id manager, Protocol *launchProtocol,
                                      KGNativeIconLaunchHandler handler);
NS_ASSUME_NONNULL_END
