// Escapist's SpringBoard — the home screen, run inside Escapist as the guest app
// com.apple.springboard (so tweaks for SpringBoard load into it).
//
// The home screen itself is iOS's SpringBoardHome framework (the one the real SpringBoard is built
// on): SBHIconManager, SBRootFolderController, SBIconView, SBIconListView, SBDockView, the App
// Library, folders and editing are Apple's classes, so tweaks that hook them hook the real thing.
// This program only does what SpringBoard.framework does around it, with the same class names:
// SpringBoard (the application), SBApplicationController / SBApplication (the installed apps,
// which are the icons' data sources), SBApplicationIcon, SBIconController (owns the icon manager
// and is its delegate) and SBHomeScreenViewController (hosts the root folder over the wallpaper).
//
// It talks to Escapist's kernel through the guest runtime (EKGuestKernel): the app list, opening
// apps and the wallpaper.
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

#pragma mark - SpringBoardHome (private framework; linked through Stubs/SpringBoardHome.tbd)

/// Passed by value (four doubles).
typedef struct {
    CGSize size;
    CGFloat scale;
    CGFloat continuousCornerRadius;
} SBIconImageInfo;

@interface SBIcon : NSObject
- (NSString *)displayNameForLocation:(nullable NSString *)location;
@property (nonatomic, copy, nullable) NSString *gridSizeClass;
@end

@interface SBLeafIcon : SBIcon
- (instancetype)initWithLeafIdentifier:(NSString *)identifier applicationBundleID:(nullable NSString *)bundleID;
@property (nonatomic, copy, readonly) NSString *leafIdentifier;
@property (nonatomic, copy, readonly, nullable) NSString *applicationBundleID;
@property (nonatomic, strong, readonly, nullable) id activeDataSource;
- (void)addIconDataSource:(id)source;
- (void)removeIconDataSource:(id)source;
- (void)setActiveDataSource:(nullable id)source;
@end

#pragma mark - Escapist's kernel

/// The kernel, through the guest runtime.
@interface SBKernel : NSObject
+ (nullable NSDictionary *)call:(uint32_t)op request:(nullable NSDictionary *)request error:(int *_Nullable)error;
@end

#pragma mark - SpringBoard.framework counterparts

/// Answers messages from SpringBoardHome that it does not implement with zero/nil (see the .m).
@interface EKSBAnswering : NSObject
+ (NSArray<NSString *> *)answeredProtocols;
@end

/// An installed app (from the kernel's list). As in iOS, the app is its icon's data source.
@interface SBApplication : EKSBAnswering
@property (nonatomic, copy) NSString *bundleIdentifier;
@property (nonatomic, copy) NSString *displayName;
@property (nonatomic, copy) NSString *path;
@property (nonatomic, copy, nullable) NSString *dataPath;   // its data container
@property (nonatomic) BOOL hidden;
@property (nonatomic, copy, nullable) id badge;
@property (nonatomic, copy, nullable) NSString *iconBundlePath;    // where the icon is when the app has no path (Escapist's loader)              // number or string, from the app (EK_OP_BADGE)
@property (nonatomic) BOOL badgeChanged;
@property (nonatomic, readonly, nullable) NSBundle *bundle;
- (nullable UIImage *)iconImage;
@end

@interface SBApplicationController : NSObject
+ (instancetype)sharedInstance;
@property (nonatomic, readonly) NSArray<SBApplication *> *allApplications;
- (nullable SBApplication *)applicationWithBundleIdentifier:(NSString *)bundleIdentifier;
/// Starts the long poll for list changes; `changed` runs on the main queue.
- (void)startWatching:(void (^)(void))changed;
@end

@interface SBApplicationIcon : SBLeafIcon
- (instancetype)initWithApplication:(SBApplication *)application;
@property (nonatomic, strong, readonly) SBApplication *application;
@end

@interface SBHomeScreenViewController : UIViewController
- (void)reloadWallpaper;
- (void)setWallpaperDimmed:(BOOL)dimmed animated:(BOOL)animated;
- (void)showFailure:(NSString *)reason;
@end

@interface SBIconController : EKSBAnswering
+ (instancetype)sharedInstance;
/// SBHIconManager.
@property (nonatomic, strong, readonly, nullable) id iconManager;
/// SBHIconModel.
@property (nonatomic, strong, readonly, nullable) id model;
@property (nonatomic, strong, readonly) SBHomeScreenViewController *homeScreenViewController;
- (void)launchApplication:(SBApplication *)application;
/// The SBApplicationIcons made so far.
- (NSArray *)applicationIcons;
/// Called on the main queue whenever the kernel's app list changes.
- (void)applicationsChanged;
- (void)saveIconState;
@end

#pragma mark - Icon style (SBIconStyle.m)

FOUNDATION_EXPORT NSNotificationName const SBIconStyleDidChangeNotification;

/// The home screen's icon style: an SBHIconImageStyleConfiguration (nil: SpringBoardHome's default),
/// chosen with iOS's own Customize picker.
@interface SBIconStyle : NSObject
+ (instancetype)shared;
@property (nonatomic, strong, nullable) id configuration;   // setting it applies, saves and posts
/// Puts the style on the home screen (its trait) and tells the icon manager.
- (void)apply;
/// Keeps what the Customize picker chooses, and answers the icon manager's question for it.
+ (void)installHooks;
@end

#pragma mark - Edit › Customize: light / dark (SBAppearanceMenu.m)

@interface SBAppearance : NSObject
@property (class, nonatomic) NSInteger choice;   // 0 automatic, 1 light, 2 dark
+ (void)applyToWindow:(UIWindow *)window;
+ (void)installHooks;
@end

#pragma mark - Room for Escapist's navigation bar (SBHomeLayout.m)

/// SpringBoardHome's root folder layout with the dock above Escapist's navigation bar and the
/// pages' rows spaced as on iOS, so the home screen covers the screen without being scaled.
@interface SBHomeLayout : NSObject
/// Before SpringBoardHome makes its first layout.
+ (void)installHooks;
@end

/// Steps that have crashed SpringBoard: one that failed twice in a row is left out (SpringBoard.m).
FOUNDATION_EXPORT BOOL SBStageFailedBefore(NSString *stage);
FOUNDATION_EXPORT void SBStageBegin(NSString *stage);
FOUNDATION_EXPORT void SBStageEnd(NSString *stage);

@interface SpringBoard : UIApplication <UIApplicationDelegate>
@property (nonatomic, strong, nullable) UIWindow *window;
- (void)_relaunchSpringBoardNow;
@end

/// SpringBoard's own status bar (SBStatusBar.m), which Escapist shows above everything.
FOUNDATION_EXPORT void SBStatusBarStart(UIWindowScene *scene);

@interface SBSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong, nullable) UIWindow *window;
@end

NS_ASSUME_NONNULL_END
