//
//  GuestHost.m
//  KAGURA
//
//  Ported in spirit from LiveContainer's MultitaskSupport/AppSceneViewController.m (Apache-2.0).
//  It spawns the embedded LiveProcess.appex extension (a separate process that runs the guest app)
//  and hosts that process's UIApplication scene fullscreen inside the host using the private
//  _UISceneHostingController API.
//
#import "GuestHost.h"
#import "KGRuntime.h"
#import <dlfcn.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <os/log.h>
#import <mach/mach.h>
extern void KGGuestLogf(const char *format, ...) NS_FORMAT_FUNCTION(1, 2);

// ---------------------------------------------------------------------------------------------
// Logging (public so it is readable from idevicesyslog).
// ---------------------------------------------------------------------------------------------
static void KGHostLogf(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[KGHost] %{public}@", message);
}

// ---------------------------------------------------------------------------------------------
// Private API surface (declared locally so this file has no dependency on the guest runtime).
// ---------------------------------------------------------------------------------------------
@class RBSProcessIdentity, RBSProcessPredicate, RBSProcessHandle, FBProcessManager;
@class UIApplicationSceneSpecification, FBSSceneSpecification;
@class _UISceneHostingControllerAdvancedConfiguration, _UISceneHostingController, _UISceneHostingView;
@class _UISceneEventDeferringHostComponent, _UIScenePresenter, FBScene;

@interface NSExtension : NSObject
+ (instancetype)extensionWithIdentifier:(NSString *)identifier error:(NSError **)error;
- (void)beginExtensionRequestWithInputItems:(NSArray *)items completion:(void (^)(NSUUID *identifier))callback;
- (int)pidForRequestIdentifier:(NSUUID *)identifier;
- (void)_kill:(int)signal;
- (void)setRequestCancellationBlock:(void (^)(NSUUID *uuid, NSError *error))callback;
- (void)setRequestInterruptionBlock:(void (^)(NSUUID *uuid))callback;
@property (nonatomic, strong, readwrite) NSArray *preferredLanguages;
@end

@interface RBSProcessPredicate : NSObject
+ (instancetype)predicateMatchingIdentifier:(NSNumber *)pid;
@end

@interface RBSProcessIdentity : NSObject
+ (instancetype)identityForEmbeddedApplicationIdentifier:(NSString *)identifier;
+ (instancetype)identityForXPCServiceIdentifier:(NSString *)identifier;
@end

@interface RBSProcessHandle : NSObject
@property (nonatomic, copy, readonly) RBSProcessIdentity *identity;
+ (instancetype)handleForPredicate:(RBSProcessPredicate *)predicate error:(NSError **)error;
- (audit_token_t)auditToken;
@end

@interface FBProcessManager : NSObject
+ (instancetype)sharedInstance;
- (void)registerProcessForAuditToken:(audit_token_t)token;
@end

@interface FBSSceneSpecification : NSObject
+ (instancetype)specification;
@end

@interface UIApplicationSceneSpecification : FBSSceneSpecification
@end

@interface _UISceneHostingControllerAdvancedConfiguration : NSObject
@property (retain, nonatomic) UIApplicationSceneSpecification *sceneSpecification;
@property (retain, nonatomic) NSOrderedSet *additionalExtensions;
- (instancetype)initWithProcessIdentity:(RBSProcessIdentity *)identity;
@end
@interface _UISceneHostingEventDeferringExtension : NSObject
@end

@interface _UISceneEventDeferringHostComponent : NSObject
@property (nonatomic) NSInteger grantBehavior;
@property (nonatomic) NSInteger selectionRequestBehavior;
- (void)setFirstResponderTrackingSelectionPath:(UIViewController *)path;
@end

@interface _UISceneHostingController : NSObject
- (instancetype)initWithAdvancedConfiguration:(_UISceneHostingControllerAdvancedConfiguration *)config;
- (instancetype)initWithProcessIdentity:(RBSProcessIdentity *)identity sceneSpecification:(FBSSceneSpecification *)specification;
- (_UISceneEventDeferringHostComponent *)_eventDeferringComponent;
- (_UISceneHostingView *)sceneView;
- (UIViewController *)sceneViewController;
- (void)invalidate;
@end

// Minimal view of the mutable scene settings we configure.
@interface UIMutableApplicationSceneSettings : NSObject
@property (nonatomic, assign) BOOL canShowAlerts;
@property (nonatomic, assign) BOOL foreground;
@property (nonatomic, assign) NSInteger level;
@property (nonatomic, assign) BOOL statusBarDisabled;
@property (nonatomic, assign) CGRect frame;
@property (nonatomic, assign) UIEdgeInsets safeAreaInsetsPortrait;
@property (nonatomic, assign) UIInterfaceOrientation interfaceOrientation;
@property (nonatomic, strong) NSString *persistenceIdentifier;
- (void)setDisplayConfiguration:(id)configuration;
@end

@interface UIMutableApplicationSceneClientSettings : NSObject
@property (nonatomic, assign) UIInterfaceOrientation interfaceOrientation;
@property (nonatomic, assign) NSInteger statusBarStyle;
@end

@class FBSMutableSceneParameters;

@interface FBScene : NSObject
- (void)configureParameters:(void (^)(FBSMutableSceneParameters *parameters))block;
@end

@interface FBSMutableSceneParameters : NSObject
- (void)updateSettingsWithBlock:(void (^)(UIMutableApplicationSceneSettings *settings))block;
- (void)updateClientSettingsWithBlock:(void (^)(UIMutableApplicationSceneClientSettings *settings))block;
@end

@interface _UIScenePresenter : NSObject
@property (nonatomic, copy, readonly) NSString *identifier;
@property (nonatomic, assign, readonly) FBScene *scene;
@end

@interface UIScreen (Private)
- (id)displayConfiguration;
@end

// ---------------------------------------------------------------------------------------------
@interface KGGuestHost ()
@property (nonatomic, strong) NSExtension *extension;
@property (nonatomic, strong) UIWindow *guestWindow;
@property (nonatomic, strong) UIViewController *hostContainer;
@property (nonatomic, strong) _UISceneHostingController *hostingController;
@property (nonatomic, strong) NSUUID *requestIdentifier;
@property (nonatomic, assign) int guestPid;
@property (nonatomic, assign) BOOL launching;
@property (nonatomic, copy) NSString *selectedApp;
@property (nonatomic, copy) NSString *selectedContainer;
@property (nonatomic, strong) UIWindowScene *pendingScene;
@end

// Set once the hosted scene is on screen; the watchdog below only dumps threads when it is not.
static BOOL g_guestScenePresented = NO;
// Implemented in main.m: PC + frame-pointer walk of every thread, written to stderr/kagura.log.
extern void dump_threads_pc(void);

@implementation KGGuestHost

+ (instancetype)shared {
    static KGGuestHost *shared;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [KGGuestHost new];
    });
    return shared;
}

- (BOOL)guestRunning {
    return self.guestPid > 0 && getpgid(self.guestPid) > 0;
}

- (BOOL)guestVisible {
    return self.guestWindow != nil && !self.guestWindow.hidden;
}

- (BOOL)launchOrResumeInWindowScene:(UIWindowScene *)windowScene error:(NSString **)errorMessage {
    const char *target = KGRGetenv("KAGURA_GUEST_TARGET");
    NSString *targetString = target ? @(target) : @"Sileo.app:SileoData:Sileo";
    NSArray *targetParts = [targetString componentsSeparatedByString:@":"];
    NSString *wantedApp = targetParts.count > 0 ? targetParts[0] : @"Sileo.app";
    NSString *wantedContainer = targetParts.count > 1 ? targetParts[1] : @"SileoData";
    // Fresh launches must publish the parsed target too; otherwise the extension
    // receives an empty `selected` value and exits before loading the guest.
    self.selectedApp = wantedApp;
    self.selectedContainer = wantedContainer;
    if (self.guestRunning && self.guestWindow) {
        if ([self.selectedApp isEqualToString:wantedApp] &&
            [self.selectedContainer isEqualToString:wantedContainer]) {
            [self showGuestWindow];
            return YES;
        }
        // Appex gives each guest its own process, so switching is a clean terminate +
        // new extension request rather than reusing the old process/address space.
        KGHostLogf(@"apex switching %@ -> %@", self.selectedApp, wantedApp);
        [self terminateGuest];
        [self tearDownGuestWindow];
        self.selectedApp = wantedApp;
        self.selectedContainer = wantedContainer;
    }
    if (self.launching) {
        return YES;
    }
    if (!windowScene) {
        if (errorMessage) *errorMessage = @"No window scene to host the guest in";
        return NO;
    }
    self.pendingScene = windowScene;
    g_guestScenePresented = NO;
    self.launching = YES;

    NSError *error = nil;
    NSExtension *extension = [NSClassFromString(@"NSExtension") extensionWithIdentifier:@"jp.amania.kagura.LiveProcess" error:&error];
    if (!extension) {
        self.launching = NO;
        if (errorMessage) *errorMessage = error.localizedDescription ?: @"Extension not found";
        KGHostLogf(@"extension lookup failed: %@", error);
        return NO;
    }
    self.extension = extension;
    extension.preferredLanguages = @[];

    [self createGuestWindowInWindowScene:windowScene];

    KGHostLogf(@"apex target app=%@ container=%@", self.selectedApp, self.selectedContainer);

    NSMutableArray *bookmarks = [NSMutableArray array];
    NSString *home = NSHomeDirectory();
    NSArray *bookmarkURLs = @[
        [NSURL fileURLWithPath:[home stringByAppendingPathComponent:@"Documents"]],
        [NSURL fileURLWithPath:[home stringByAppendingPathComponent:
            [NSString stringWithFormat:@"Documents/Applications/%@", self.selectedApp]]],
        [NSURL fileURLWithPath:[home stringByAppendingPathComponent:
            [NSString stringWithFormat:@"Documents/bindfs/var/jb/Applications/%@", self.selectedApp]]],
        [NSURL fileURLWithPath:[home stringByAppendingPathComponent:
            [NSString stringWithFormat:@"Documents/Data/Application/%@", self.selectedContainer]]],
        [NSURL fileURLWithPath:[home stringByAppendingPathComponent:@"Documents/Tweaks"]],
    ];
    for (NSURL *url in bookmarkURLs) {
        NSData *data = [url bookmarkDataWithOptions:(1 << 11) // NSURLBookmarkCreationWithSecurityScope
                      includingResourceValuesForKeys:nil relativeToURL:nil error:nil];
        if (data) [bookmarks addObject:data];
    }
    KGHostLogf(@"apex bookmarks=%lu home=%@", (unsigned long)bookmarks.count, home);

    NSExtensionItem *item = [NSExtensionItem new];
    NSMutableDictionary *userInfo = [NSMutableDictionary dictionary];
    if (self.selectedApp) userInfo[@"selected"] = self.selectedApp;
    if (self.selectedContainer) userInfo[@"selectedContainer"] = self.selectedContainer;
    userInfo[@"hostUrlScheme"] = @"sbhost";
    if (home) userInfo[@"lcHomePath"] = home;
    userInfo[@"bookmarks"] = bookmarks ?: @[];
    item.userInfo = userInfo;
    KGHostLogf(@"apex userInfo keys=%@ selected=%@ container=%@ home=%@",
               userInfo.allKeys, self.selectedApp, self.selectedContainer, home);

    __weak typeof(self) weakSelf = self;
    [extension setRequestCancellationBlock:^(NSUUID *uuid, NSError *error) {
        KGHostLogf(@"extension request cancelled: %@", error);
        [weakSelf tearDownGuestWindow];
    }];
    [extension setRequestInterruptionBlock:^(NSUUID *uuid) {
        KGHostLogf(@"extension request interrupted");
        [weakSelf tearDownGuestWindow];
    }];

    [extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *identifier) {
        __strong typeof(self) self = weakSelf;
        if (!self) return;
        self.launching = NO;
        if (!identifier) {
            KGHostLogf(@"beginExtensionRequest failed (nil identifier)");
            [self tearDownGuestWindow];
            return;
        }
        self.requestIdentifier = identifier;
        self.guestPid = [extension pidForRequestIdentifier:identifier];
        KGHostLogf(@"guest spawned pid=%d", self.guestPid);
        // The extension copies the guest into its own container before loading it.
        // Attaching _UISceneHostingController before that finishes makes the host block
        // in FrontBoard and get watchdog-killed for large IPAs. Wait for the process to
        // settle, then attach the remote scene.
        double delay = 5.0;
        const char *delayEnv = KGRGetenv("KAGURA_APEX_SCENE_DELAY");
        if (delayEnv) delay = atof(delayEnv);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            [self setUpAppPresenter];
        });

    }];
    return YES;
}

- (void)createGuestWindowInWindowScene:(UIWindowScene *)windowScene {
    if (self.guestWindow) {
        return;
    }
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:windowScene];
    // The host's window scene reports 402x874 while the physical screen is 390x844.
    // Using the scene coordinate space made appex guests render ~3% too wide and
    // clipped on both sides. Size the guest window to the actual screen.
    window.frame = UIScreen.mainScreen.bounds;
    window.windowLevel = UIWindowLevelNormal + 1;
    UIViewController *container = [UIViewController new];
    container.view.backgroundColor = [UIColor blackColor];
    window.rootViewController = container;
    self.hostContainer = container;
    self.guestWindow = window;
}

- (void)showGuestWindow {
    if (!self.guestWindow) return;
    self.guestWindow.hidden = NO;
    [self.guestWindow makeKeyAndVisible];
    KGHostLogf(@"guest window shown");
}

- (void)setUpAppPresenter {
    // LiveContainer performs this on the main thread: _UISceneHostingController's
    // FrontBoard/BoardServices setup is orchestrated by the main run loop. Dispatching it
    // off-main was the source of the 12-second hang in the earlier KAGURA port.
    [self setUpAppPresenterOffMain];
    // Watchdog: if the scene never makes it on screen, dump every thread once so the hang site is
    // visible in kagura.log (the hosting call blocks inside BoardServices/FrontBoard).
    static int s_armed = 0;
    if (s_armed < 2) {
        s_armed++;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            if (!g_guestScenePresented) {
                KGHostLogf(@"watchdog: scene not presented after 12s - dumping threads");
                dump_threads_pc();
            } else {
                KGHostLogf(@"watchdog: scene presented (ok)");
            }
        });
    }
}

- (void)setUpAppPresenterOffMain {
    KGHostLogf(@"setUpAppPresenter start pid=%d (off-main)", self.guestPid);
    if (self.guestPid <= 0) {
        KGHostLogf(@"no guest pid; cannot host scene");
        dispatch_async(dispatch_get_main_queue(), ^{ [self tearDownGuestWindow]; });
        return;
    }

    RBSProcessIdentity *identity = nil;
    if (KGRGetenv("KAGURA_IDENTITY_BY_BUNDLE")) {
        // Avoids the synchronous RBS lookups below, which hang inside the SpringBoard-replica host.
        identity = [NSClassFromString(@"RBSProcessIdentity") identityForEmbeddedApplicationIdentifier:@"jp.amania.kagura.LiveProcess"];
        KGHostLogf(@"identity by bundle id: %@", identity);
    } else {
        RBSProcessPredicate *predicate = [NSClassFromString(@"RBSProcessPredicate") predicateMatchingIdentifier:@(self.guestPid)];
        RBSProcessHandle *processHandle = [NSClassFromString(@"RBSProcessHandle") handleForPredicate:predicate error:nil];
        if (!processHandle) {
            KGHostLogf(@"no RBSProcessHandle for pid %d", self.guestPid);
            dispatch_async(dispatch_get_main_queue(), ^{ [self tearDownGuestWindow]; });
            return;
        }
        KGHostLogf(@"got RBSProcessHandle %@", processHandle);
        FBProcessManager *manager = [NSClassFromString(@"FBProcessManager") sharedInstance];
        KGHostLogf(@"calling auditToken");
        audit_token_t token = [processHandle auditToken];
        KGHostLogf(@"got auditToken; registering with FBProcessManager");
        if (KGRGetenv("KAGURA_SKIP_RBS_REGISTER")) {
            KGHostLogf(@"skipped audit token registration");
        } else {
            [manager registerProcessForAuditToken:token];
            KGHostLogf(@"registered audit token");
        }
        identity = processHandle.identity;
    }

    UIApplicationSceneSpecification *specification = [NSClassFromString(@"UIApplicationSceneSpecification") specification];
    KGHostLogf(@"got scene specification");
    _UISceneHostingController *hostingController = nil;
    if (KGRGetenv("KAGURA_LEGACY_HOSTING")) {
        KGHostLogf(@"legacy init: entering");
        hostingController = [[NSClassFromString(@"_UISceneHostingController") alloc] initWithProcessIdentity:identity sceneSpecification:specification];
        KGHostLogf(@"created hosting controller (legacy init)");
    } else {
        KGHostLogf(@"advanced init: entering initWithProcessIdentity");
        _UISceneHostingControllerAdvancedConfiguration *configuration =
            [[NSClassFromString(@"_UISceneHostingControllerAdvancedConfiguration") alloc] initWithProcessIdentity:identity];
        KGHostLogf(@"created advanced configuration");
        configuration.sceneSpecification = specification;
        if (@available(iOS 27.0, *)) {
            // iOS 27 handles event deferring internally.
        } else if (NSClassFromString(@"_UISceneHostingEventDeferringExtension")) {
            configuration.additionalExtensions = [NSOrderedSet orderedSetWithArray:
                @[NSClassFromString(@"_UISceneHostingEventDeferringExtension")]];
        }
        KGHostLogf(@"built advanced configuration");
        KGHostLogf(@"advanced init: entering initWithAdvancedConfiguration");
        hostingController = [[NSClassFromString(@"_UISceneHostingController") alloc] initWithAdvancedConfiguration:configuration];
        KGHostLogf(@"created hosting controller (advanced init)");
    }
    if (!hostingController) {
        KGHostLogf(@"could not create _UISceneHostingController");
        dispatch_async(dispatch_get_main_queue(), ^{ [self tearDownGuestWindow]; });
        return;
    }
    self.hostingController = hostingController;
    KGHostLogf(@"created _UISceneHostingController");

    dispatch_async(dispatch_get_main_queue(), ^{
        [self presentHostedScene];
    });
}

- (void)presentHostedScene {
    _UISceneHostingController *hostingController = self.hostingController;
    // Do NOT use hostingController.sceneView here: it breaks keyboard focus on some iOS versions.
    UIView *contentView = hostingController.sceneViewController.view;
    KGHostLogf(@"sceneViewController=%@ view=%@", hostingController.sceneViewController, contentView);
    contentView.clipsToBounds = NO;
    _UIScenePresenter *presenter = [contentView valueForKey:@"_scenePresenter"];
    FBScene *scene = presenter.scene;
    KGHostLogf(@"presenter=%@ scene=%@", presenter, scene);

    CGRect frame = self.guestWindow.bounds;
    [scene configureParameters:^(FBSMutableSceneParameters *parameters) {
        [parameters updateSettingsWithBlock:^(UIMutableApplicationSceneSettings *settings) {
            settings.canShowAlerts = YES;
            settings.foreground = YES;
            settings.level = 1;
            settings.statusBarDisabled = YES;
            settings.persistenceIdentifier = self.selectedContainer ?: @"SileoData";
            settings.frame = UIScreen.mainScreen.bounds;
            // The remote app must receive the host scene's safe area; otherwise it
            // lays out under the status bar and home indicator.
            UIEdgeInsets safeInsets = UIEdgeInsetsZero;
            for (UIWindow *hostWindow in UIApplication.sharedApplication.windows) {
                if (hostWindow == self.guestWindow || hostWindow.hidden) continue;
                safeInsets = hostWindow.safeAreaInsets;
                if (safeInsets.top > 0 || safeInsets.bottom > 0) break;
            }
            if (safeInsets.top == 0 && safeInsets.bottom == 0) {
                CGFloat top = 59.0;
                if (self.guestWindow.windowScene.statusBarManager)
                    top = MAX(47.0, self.guestWindow.windowScene.statusBarManager.statusBarFrame.size.height);
                safeInsets = UIEdgeInsetsMake(top, 0, 34, 0);
            }
            @try {
                settings.safeAreaInsetsPortrait = safeInsets;
            } @catch (__unused NSException *e) {}
            KGHostLogf(@"apex safe area top=%.1f bottom=%.1f", safeInsets.top, safeInsets.bottom);
            [settings setDisplayConfiguration:UIScreen.mainScreen.displayConfiguration];
        }];
        [parameters updateClientSettingsWithBlock:^(UIMutableApplicationSceneClientSettings *clientSettings) {
            clientSettings.interfaceOrientation = UIInterfaceOrientationPortrait;
            clientSettings.statusBarStyle = 0;
        }];
    }];

    if (@available(iOS 27.0, *)) {
        _UISceneEventDeferringHostComponent *deferring = [hostingController _eventDeferringComponent];
        if (deferring) {
            [deferring setValue:hostingController.sceneViewController forKey:@"_firstResponderTrackingSelectionPath"];
            deferring.grantBehavior = 2;
            deferring.selectionRequestBehavior = 2;
        }
    }

    UIViewController *sceneViewController = hostingController.sceneViewController;
    [self.hostContainer addChildViewController:sceneViewController];
    contentView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.hostContainer.view addSubview:contentView];
    [NSLayoutConstraint activateConstraints:@[
        [contentView.leadingAnchor constraintEqualToAnchor:self.hostContainer.view.leadingAnchor],
        [contentView.trailingAnchor constraintEqualToAnchor:self.hostContainer.view.trailingAnchor],
        [contentView.topAnchor constraintEqualToAnchor:self.hostContainer.view.topAnchor],
        [contentView.bottomAnchor constraintEqualToAnchor:self.hostContainer.view.bottomAnchor],
    ]];
    [sceneViewController didMoveToParentViewController:self.hostContainer];
    [self.hostContainer.view layoutIfNeeded];
    // The guest's UIScreen still reports the host window-scene size (402x874 on
    // this device) while the physical screen is 390x844. Scale the remote content
    // down to the screen so it is not clipped left/right.
    CGSize sceneSize = self.guestWindow.windowScene.coordinateSpace.bounds.size;
    CGSize screenSize = UIScreen.mainScreen.bounds.size;
    CGSize guestSize = sceneSize;
    for (UIWindow *hostWindow in UIApplication.sharedApplication.windows) {
        if (hostWindow != self.guestWindow && hostWindow.bounds.size.width > guestSize.width)
            guestSize = hostWindow.bounds.size;
    }
    if (guestSize.width > screenSize.width + 1 || guestSize.height > screenSize.height + 1) {
        contentView.transform = CGAffineTransformMakeScale(screenSize.width / guestSize.width,
                                                           screenSize.height / guestSize.height);
        contentView.center = CGPointMake(screenSize.width / 2.0, screenSize.height / 2.0);
    } else {
        // The guest extension's UIScreen is the host window scene (402x874 on
        // iPhone 16e) even though the physical screen is 390x844. Fit that
        // slightly larger guest canvas into the screen instead of clipping it.
        CGFloat guestW = screenSize.width + 12.0;
        CGFloat guestH = screenSize.height + 30.0;
        contentView.transform = CGAffineTransformMakeScale(screenSize.width / guestW,
                                                           screenSize.height / guestH);
        contentView.center = CGPointMake(screenSize.width / 2.0, screenSize.height / 2.0);
    }
    KGGuestLogf("apex layout content=%s bounds=%s host=%s guest=%s screen=%s",
                NSStringFromCGRect(contentView.frame).UTF8String,
                NSStringFromCGRect(contentView.bounds).UTF8String,
                NSStringFromCGRect(self.hostContainer.view.bounds).UTF8String,
                NSStringFromCGSize(guestSize).UTF8String,
                NSStringFromCGSize(screenSize).UTF8String);

    [self installHomeOverlay];
    [self showGuestWindow];
    g_guestScenePresented = YES;
    // Re-apply the fit after the hosting controller lays out its scene; it resets
    // the remote view's transform during presentation.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        CGSize screen = UIScreen.mainScreen.bounds.size;
        contentView.transform = CGAffineTransformMakeScale(screen.width / (screen.width + 12.0),
                                                           screen.height / (screen.height + 30.0));
        contentView.center = CGPointMake(screen.width / 2.0, screen.height / 2.0);
    });
    KGHostLogf(@"guest scene hosted fullscreen");
}

// A home-indicator style overlay sitting on top of the guest so the user can leave the guest and
// return to the (still running) home without killing the guest process.
- (void)installHomeOverlay {
    CGFloat width = 140, height = 6;
    UIView *homeBar = [[UIView alloc] initWithFrame:CGRectMake((self.hostContainer.view.bounds.size.width - width) / 2.0,
                                                               self.hostContainer.view.bounds.size.height - 12,
                                                               width, height)];
    homeBar.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin;
    homeBar.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.35];
    homeBar.layer.cornerRadius = height / 2.0;
    homeBar.userInteractionEnabled = YES;
    [homeBar addGestureRecognizer:[[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(handleHomeOverlayTap)]];
    [self.hostContainer.view addSubview:homeBar];
}

- (void)handleHomeOverlayTap {
    [self returnHome];
}

- (void)returnHome {
    if (!self.guestWindow) return;
    self.guestWindow.hidden = YES;
    KGHostLogf(@"returned home; guest pid=%d still alive=%d", self.guestPid, self.guestRunning);
}

- (void)tearDownGuestWindow {
    if (self.hostingController) {
        [self.hostingController invalidate];
        self.hostingController = nil;
    }
    if (self.guestWindow) {
        self.guestWindow.hidden = YES;
        self.guestWindow = nil;
    }
    self.hostContainer = nil;
    self.guestPid = 0;
    self.requestIdentifier = nil;
}

- (void)terminateGuest {
    if (self.guestRunning && self.extension) {
        [self.extension _kill:SIGTERM];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [self.extension _kill:SIGKILL];
        });
    }
    [self tearDownGuestWindow];
    self.extension = nil;
    KGHostLogf(@"guest terminated");
}

@end

BOOL KGGuestHostLaunchCurrentTarget(UIWindowScene *windowScene, NSString **errorMessage) {
    return [[KGGuestHost shared] launchOrResumeInWindowScene:windowScene error:errorMessage];
}

void KGGuestHostReturnHome(void) {
    [[KGGuestHost shared] returnHome];
}
