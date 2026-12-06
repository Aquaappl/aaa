// Escapist — the shell: home (SpringBoard scene), the app in front, the navigation bar.
#pragma once
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface EKShellViewController : UIViewController
+ (instancetype)shared;
- (void)showLoader;
- (void)showHomeAnimated:(BOOL)animated;
- (void)respring;
/// The photo picker for the home screen's wallpaper (Edit › Edit Wallpaper, and the loader's
/// Wallpaper…). The picture is saved where the SpringBoard reads it and the SpringBoard is told.
- (void)pickWallpaper;
/// A certificate was imported or removed.
- (void)certificateChanged;
@end

NS_ASSUME_NONNULL_END
