// Escapist — the loader (Escapist's own app on the home screen). Its screens are Dopamine's
// (third_party/dopamine, MIT): DONavigationController with DOMainViewController, settings, credits.
#pragma once
#import <UIKit/UIKit.h>

@interface EKLoaderViewController : UIViewController
@property (class, readonly, weak) EKLoaderViewController *current;
/// The certificate or the installation changed: the main screen's button follows.
- (void)refresh;
/// Builds Dopamine's UI again with a fade (theme changed, after installing, after an error).
- (void)relaunch;
@end
