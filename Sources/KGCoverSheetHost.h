//
//  KGCoverSheetHost.h
//  KAGURA
//
//  Hosts the real CoverSheet (`CSCoverSheetViewController`) inside the KAGURA home
//  window. It is not a reproduction: the controller comes from the system
//  CoverSheet.framework, so the sheet keeps its own layout and gestures.
//
//  Scope on purpose: no link to the device notification store, and no control over
//  the device lock state. The list is simply empty. Presenting is a downward pull
//  from the top edge of the home screen; swiping up, or pressing the floating home
//  button, returns to the home screen.
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface KGCoverSheetHost : NSObject

/// True when this OS ships a CoverSheet controller we can host.
+ (BOOL)isAvailable;

/// True between a successful installInView:hostController: and process exit.
/// KGHomeRootVC reads this to defer the system's top-edge gesture.
+ (BOOL)isInstalled;

/// Installs the pull-down gesture on `hostView` (the home view) and hosts the
/// sheet inside `hostController`. Returns nil when the framework is unavailable,
/// so callers can keep the plain home screen.
+ (nullable instancetype)installInView:(UIView *)hostView hostController:(UIViewController *)hostController;

/// Present / dismiss without a gesture. Both are safe to call when already in
/// that state.
- (void)presentAnimated:(BOOL)animated;
- (void)dismissAnimated:(BOOL)animated;

@property (nonatomic, readonly, getter=isPresented) BOOL presented;

/// Plays the home icon fly-in (icons from outside the screen, the Dock as one
/// unit) once SpringBoard has built the grid. Retries briefly on launch.
+ (void)playHomeIconFlyInInView:(UIView *)homeView;

/// One-line description of the hosted view state, for diagnostics.
- (NSString *)debugSummary;

/// Writes every window and the sheet's view tree (class, frame, alpha, hidden)
/// to tmp/kagura-coversheet-tree.txt, to identify stray elements on device.
- (void)dumpViewTree;

@end

NS_ASSUME_NONNULL_END
