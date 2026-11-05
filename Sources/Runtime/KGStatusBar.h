//
//  KGStatusBar.h
//  KAGURA
//
//  The SpringBoard replica draws its own status bar. `KGStatusBarHostVC` is used as the root view
//  controller of the host's home windows and hides the *system* status bar, so the home screen
//  shows the replica's bar instead of the app's; the guest (Sileo) keeps the system one because its
//  window is key while it is on screen.
//

#import <UIKit/UIKit.h>

@interface KGStatusBarHostVC : UIViewController
@end

@interface KGReplicaStatusBar : UIView
// Adds the bar to the top of `hostView` (and keeps it there) and returns it.
+ (instancetype)installInView:(UIView *)hostView;
- (void)refresh;
@end

// Diagnostic: which status-bar classes/frameworks are usable inside this process.
// Used to decide between hosting the real view classes and drawing from the real
// data providers. Never called unless KAGURA_STATUS_PROBE is set.
NSString *KGStatusBarAvailabilityReport(void);

// The status bar KAGURA draws itself: the real UIKit status bar view
// (UIStatusBar_Modern) fed with STStatusBarData entries built from this device.
@interface KGSystemStatusBar : UIView
// Guest windows: the view whose top band decides the text colour (the hosted
// scene view; the window itself renders nothing in a snapshot).
@property (nonatomic, weak) UIView *samplingView;
// Returns 0 (dark text), 1 (light text) or -1 (decide from the background).
// Guests publish their preferred style in the hosted scene's client settings.
@property (nonatomic, copy) NSInteger (^styleProvider)(void);
+ (instancetype)installInView:(UIView *)hostView;
- (void)refresh;
- (void)setLightContent:(BOOL)lightContent;
@end
