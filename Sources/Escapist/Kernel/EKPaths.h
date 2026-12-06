// Escapist — where things live in the host's data container (all canonical real paths).
//
//   Library/Escapist/                base
//     .jbroot-<RAND>/                the jailbreak root: the OwnGoal Stripe bootstrap and everything dpkg installs
//     rootfs/                        stands in for parts of "/" a sandboxed app cannot write
//                                    (var/mobile, var/root, tmp) and holds the SpringBoard bundle
//     Logs/                          kernel.log, guest logs, daemon logs
//     State/                         signing database, settings
#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface EKPaths : NSObject
@property (class, readonly) NSString *home;      // realpath(NSHomeDirectory())
@property (class, readonly) NSString *base;
@property (class, readonly) NSString *rootfs;
@property (class, readonly) NSString *logs;
@property (class, readonly) NSString *state;
/// The jailbreak root, or nil before the bootstrap is installed.
@property (class, readonly, nullable) NSString *jbroot;
/// A new .jbroot-<RAND> path (for the installer; does not create it).
+ (NSString *)makeNewJBRoot;
+ (void)forgetJBRoot;
/// An app's data container (created on demand).
+ (NSString *)dataContainerForBundleID:(NSString *)bundleID;
/// The SpringBoard bundle inside rootfs.
@property (class, readonly) NSString *springBoardBundle;

/// Resolves a path a guest asked to execute or open, the way the guest meant it:
/// jbroot paths as they are, "/rootfs/X" as "/X", and absolute paths that do not exist in the
/// real root under the jbroot (then the emulated rootfs). Returns nil if nothing exists.
+ (nullable NSString *)resolveGuestPath:(NSString *)path;
/// A path of the jbroot's namespace ("/usr/bin/x") as a real path, links followed (nil if missing).
+ (nullable NSString *)jbrootResolve:(NSString *)virtualPath depth:(int)depth;
/// Turns absolute links in the jbroot that only resolve inside it into relative ones (packages
/// install some; nothing outside the jbroot could follow them). Returns how many were fixed.
+ (NSUInteger)repairAbsoluteLinks;
/// After an update the data container's UUID (so every absolute path) changes; links that packages
/// made with real paths (update-alternatives' /usr/bin/awk, prep_bootstrap's /User) still name the
/// old container. Rewrites them to the current one, once per move. Returns how many were fixed.
+ (NSUInteger)repairMovedContainerLinks;
/// Real path for an absolute guest path into the parts of "/" that are emulated (var/mobile, …),
/// or nil if `path` is not one of them.
+ (nullable NSString *)emulatedPathFor:(NSString *)path;
@end

NS_ASSUME_NONNULL_END
