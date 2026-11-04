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
