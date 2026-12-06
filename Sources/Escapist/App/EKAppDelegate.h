#pragma once
#import <UIKit/UIKit.h>

@interface EKAppDelegate : UIResponder <UIApplicationDelegate>
/// escapist://certificate?… (SideStore's answer) and escapist://loader.
+ (BOOL)handleURL:(NSURL *)url;
@end

@interface EKSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow *window;
@end
