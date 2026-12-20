// Escapist — a guest app's scene, hosted in Escapist's window.
#pragma once
#import <UIKit/UIKit.h>
#import "../Kernel/EKKernel.h"

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSNotificationName const EKSceneStatusBarDidChange;

@interface EKSceneViewController : UIViewController
@property (nonatomic, readonly) EKProcess *process;
@property (nonatomic, readonly) pid_t pid;               // real pid of the extension process
@property (nonatomic, readonly, copy) NSString *bundleID;
@property (nonatomic) BOOL sceneForeground;
@property (nonatomic, readonly) BOOL hosted;
@property (nonatomic) CGFloat bottomInset;               // the navigation bar the app should keep clear of
/// What the app asks of the status bar (its scene's client settings): Escapist's status bar follows
/// the app in front, as iOS's does. Posts EKSceneStatusBarDidChange when it changes.
@property (nonatomic, readonly) UIStatusBarStyle appStatusBarStyle;
@property (nonatomic, readonly) BOOL appStatusBarHidden;
- (instancetype)initWithProcess:(EKProcess *)process;
- (void)updateScene;
- (void)openURL:(NSString *)url;
- (UIView *)snapshot;
- (void)invalidate;
@end

NS_ASSUME_NONNULL_END
