// Escapist — see DOSceneDelegate.h.
#import "DOSceneDelegate.h"
#import "EKLoaderViewController.h"

@implementation DOSceneDelegate
+ (void)relaunch { [EKLoaderViewController.current relaunch]; }
@end
