// Escapist — stands in for Dopamine's DOSceneDelegate (the loader is not its own scene in
// Escapist): +relaunch builds the loader's Dopamine UI again, as Dopamine rebuilds its window.
#pragma once
#import <UIKit/UIKit.h>

@interface DOSceneDelegate : NSObject
+ (void)relaunch;
@end
