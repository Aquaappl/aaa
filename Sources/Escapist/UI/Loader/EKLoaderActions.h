// Escapist — what the loader does (certificate, packages and apps from Files, tweaks, wallpaper,
// logs, uninstall), apart from how it looks. The look is Dopamine's (third_party/dopamine).
#pragma once
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface EKLoaderActions : NSObject
+ (instancetype)shared;
@property (readonly) BOOL hasCertificate;
@property (readonly) BOOL isInstalled;
@property (readonly, nullable) NSString *certificateSummary;
@property (readonly, nullable) NSString *bootstrapName;
@property (readonly) NSString *buildID;
@property (nonatomic) BOOL tweaksEnabled;
/// Rootless packages installed like roothide ones: their package indexes list them as roothide ones and
/// dpkg gets them converted by RootHide Patcher (EKRootlessIndex.c, LiveProcess/EKRootlessDebs.c).
/// Turning it on or off rewrites the indexes already downloaded, so no refresh is needed.
@property (nonatomic) BOOL rootlessPackagesEnabled;

/// Import from SideStore or a .p12 file, or remove: an action sheet anchored to `sender`.
- (void)certificateFrom:(UIViewController *)vc sender:(nullable UIView *)sender;
/// .deb / .ipa / .tipa imports. `progress` gets one summary per file.
- (void)importPackagesFrom:(UIViewController *)vc progress:(nullable void (^)(NSString *line))progress done:(nullable void (^)(void))done;
- (void)logsFrom:(UIViewController *)vc;
- (void)uninstallFrom:(UIViewController *)vc done:(nullable void (^)(void))done;
- (void)pickWallpaper;
- (void)respring;
/// Every program stops and starts again (launchctl reboot userspace).
- (void)restartAll;
- (void)alertFrom:(UIViewController *)vc title:(NSString *)title message:(nullable NSString *)message;
@end

@interface EKLoaderActions (HomeOptions)
- (void)homeOptionsFrom:(UIViewController *)vc;
@end

NS_ASSUME_NONNULL_END
