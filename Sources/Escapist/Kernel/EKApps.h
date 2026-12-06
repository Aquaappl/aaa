// Escapist — the apps the guest SpringBoard shows: every .app in the jbroot's /Applications
// (what dpkg installed), plus Escapist's own loader as a pseudo-app. Rescanned when the folder
// changes and when a guest runs uicache.
#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@class EKRequest;

@interface EKApp : NSObject
@property (copy) NSString *bundleID;
@property (copy) NSString *name;
@property (copy) NSString *path;              // bundle (real path)
@property (copy, nullable) NSString *dataPath; // its data container (HOME)
@property (copy, nullable) NSString *executablePath;
@property (copy) NSArray<NSString *> *urlSchemes;
@property BOOL hidden;
@property (copy, nullable) id badge;          // the app's icon badge (number or string)
- (NSDictionary *)plist;                      // what SpringBoard gets
@end

@interface EKApps : NSObject
@property (class, readonly) EKApps *shared;
@property (readonly) NSInteger generation;
@property (readonly) NSArray<EKApp *> *apps;
- (void)rescan;
- (void)startWatching;
- (nullable EKApp *)appWithID:(NSString *)bundleID;
- (nullable NSString *)bundleIDForURL:(NSString *)url;
/// Answers an EK_OP_APPS request now if the list is newer than `generation`, else when it changes.
- (void)answer:(EKRequest *)request newerThan:(NSInteger)generation;
/// Icon badges (what an app gave -[UIApplication setApplicationIconBadgeNumber:] and the like), kept
/// in State/badges.plist and handed to SpringBoard with the list. nil, 0 or "" clears.
- (void)setBadge:(nullable id)value forBundleID:(NSString *)bundleID;
- (nullable id)badgeForBundleID:(NSString *)bundleID;
@end

NS_ASSUME_NONNULL_END
