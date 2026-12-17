// Escapist — installing the bootstrap and packages into Escapist's container (see EKInstaller.m).
#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface EKInstaller : NSObject
@property (class, readonly) BOOL isInstalled;
@property (class, readonly, nullable) NSDictionary *installInfo;
@property (class, readonly) NSString *installLogPath;
/// Downloads and installs OwnGoal Stripe and the package managers. Callbacks on the main queue.
+ (void)installWithProgress:(nullable void (^)(NSString *line))progress completion:(nullable void (^)(BOOL ok, NSString *summary))completion;
/// Stops every guest and removes the jbroot and the emulated rootfs's contents.
+ (void)uninstallWithCompletion:(nullable void (^)(void))completion;
/// Unpacks the bundled SpringBoard into rootfs when missing or from another build.
+ (BOOL)ensureSpringBoard;
/// Installs a .deb (apt/dpkg) or an .ipa or .tipa (into the jbroot's Applications) picked in Files.
+ (void)importFile:(NSURL *)url progress:(nullable void (^)(NSString *line))progress completion:(nullable void (^)(BOOL ok, NSString *summary))completion;
/// Whether an import since the last call changed the tweaks (then SpringBoard should be restarted).
+ (BOOL)takeImportNeedsRespring;
@end

NS_ASSUME_NONNULL_END
