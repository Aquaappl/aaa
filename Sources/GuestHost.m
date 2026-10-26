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
#import <notify.h>
extern void KGGuestLogf(const char *format, ...) NS_FORMAT_FUNCTION(1, 2);
extern void KGSBHSetCatalogVisible(int visible);

// ---------------------------------------------------------------------------------------------
// Logging (public so it is readable from idevicesyslog).
// ---------------------------------------------------------------------------------------------
static void KGHostWriteFileLog(NSString *message) {
    static dispatch_queue_t logQueue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ logQueue = dispatch_queue_create("jp.amania.kagura.hostlog", DISPATCH_QUEUE_SERIAL); });
    dispatch_async(logQueue, ^{
        NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:@"tmp/kagura.log"];
        NSFileManager *fm = NSFileManager.defaultManager;
        if (![fm fileExistsAtPath:path]) [fm createFileAtPath:path contents:nil attributes:nil];
        NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
        if (!handle) return;
        @try {
            [handle seekToEndOfFile];
            NSString *line = [NSString stringWithFormat:@"[KGHost %@] %@\n", [NSDate date], message];
            [handle writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        } @catch (__unused NSException *e) {}
        [handle closeFile];
    });
}
static void KGHostLogf(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    os_log_with_type(OS_LOG_DEFAULT, OS_LOG_TYPE_DEFAULT, "[KGHost] %{public}@", message);
    KGHostWriteFileLog(message);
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
@property (nonatomic, strong) NSMutableArray<NSMutableDictionary *> *recents;
@property (nonatomic) NSUInteger generation;
@property (nonatomic) BOOL wantsVisible;
@property (nonatomic, copy) NSString *stageReadyNotification;
@property (nonatomic) int stageReadyToken;
@property (nonatomic) BOOL stageReadyReceived;
@property (nonatomic) BOOL presenterStarted;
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
- (void)cancelStageReadyObserver {
    if (self.stageReadyToken) {
        notify_cancel(self.stageReadyToken);
        self.stageReadyToken = 0;
    }
    self.stageReadyNotification = nil;
}

- (NSArray<NSDictionary *> *)sessions {
    NSMutableArray *result = [NSMutableArray array];
    for (NSDictionary *entry in self.recents) {
        NSMutableDictionary *row = [entry mutableCopy];
        BOOL current = [row[@"app"] isEqual:self.selectedApp] && [row[@"container"] isEqual:self.selectedContainer];
        row[@"state"] = current && self.launching ? @"launching" : (current && self.guestRunning ? @"running" : @"stopped");
        row[@"visible"] = @(current && self.guestVisible);
        [result addObject:row];
    }
    return result;
}

- (BOOL)launchTarget:(NSString *)target inWindowScene:(UIWindowScene *)scene error:(NSString **)errorMessage {
    NSArray *parts = [target componentsSeparatedByString:@":"];
    if (parts.count < 2 || ![parts[0] length] || ![parts[1] length]) {
        if (errorMessage) *errorMessage = @"Invalid app target";
        return NO;
    }
    return [self launchApp:parts[0] container:parts[1] name:parts.count > 2 ? parts[2] : [parts[0] stringByDeletingPathExtension] scene:scene error:errorMessage];
}

- (void)terminateTarget:(NSString *)target {
    NSArray *parts = [target componentsSeparatedByString:@":"];
    if (parts.count >= 2 && [parts[0] isEqual:self.selectedApp] && [parts[1] isEqual:self.selectedContainer]) [self terminateGuest];
}

- (void)captureGuestSnapshot {
    if (!self.guestVisible || !self.hostingController) return;
    UIView *surface = self.hostingController.sceneViewController.view;
    if (CGRectIsEmpty(surface.bounds)) return;
    // Never capture UIApplication windows: those include the home and switcher.
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:surface.bounds.size];
    __block BOOL captured = NO;
    UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        captured = [surface drawViewHierarchyInRect:surface.bounds afterScreenUpdates:NO];
    }];
    if (captured && self.recents.count) self.recents.firstObject[@"snapshot"] = image;
}

- (BOOL)launchOrResumeInWindowScene:(UIWindowScene *)windowScene error:(NSString **)errorMessage {
    const char *target = KGRGetenv("KAGURA_GUEST_TARGET");
    NSString *targetString = target ? @(target) : @"Sileo.app:SileoData:Sileo";
    return [self launchTarget:targetString inWindowScene:windowScene error:errorMessage];
}

- (BOOL)launchOrResumeSafeInWindowScene:(UIWindowScene *)windowScene error:(NSString **)errorMessage {
    // A thrown NSException here used to abort the whole host (SIGABRT in
    // objc_exception_throw under the startHomeInScene autolaunch block).
    @try {
        return [self launchOrResumeInWindowScene:windowScene error:errorMessage];
    } @catch (NSException *exception) {
        KGHostLogf(@"launchOrResume threw %@: %@\n%@", exception.name, exception.reason, exception.callStackSymbols);
        if (errorMessage) *errorMessage = exception.reason ?: exception.name;
        self.launching = NO;
        return NO;
    }
}

- (BOOL)launchApp:(NSString *)wantedApp container:(NSString *)wantedContainer name:(NSString *)name scene:(UIWindowScene *)windowScene error:(NSString **)errorMessage {
    if (!windowScene) {
        if (errorMessage) *errorMessage = @"No window scene to host the guest in";
        return NO;
    }
    KGSBHSetCatalogVisible(0);
    self.wantsVisible = YES;
    BOOL same = [self.selectedApp isEqual:wantedApp] && [self.selectedContainer isEqual:wantedContainer];
    if (same && self.launching) return YES;
    if (same && self.guestRunning && self.hostingController) { [self showGuestWindow]; return YES; }
    [self captureGuestSnapshot];
    [self terminateGuest];
    self.wantsVisible = YES;
    self.selectedApp = wantedApp;
    self.selectedContainer = wantedContainer;
    if (!self.recents) self.recents = [NSMutableArray array];
    NSMutableDictionary *recent = nil;
    for (NSMutableDictionary *row in self.recents) {
        if ([row[@"app"] isEqual:wantedApp] && [row[@"container"] isEqual:wantedContainer]) { recent = row; break; }
    }
    if (recent) [self.recents removeObject:recent];
    else recent = [@{@"app": wantedApp, @"container": wantedContainer, @"name": name} mutableCopy];
    NSString *bundlePath = [NSHomeDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"Documents/Applications/%@", wantedApp]];
    NSDictionary *bundleInfo = [NSDictionary dictionaryWithContentsOfFile:
        [bundlePath stringByAppendingPathComponent:@"Info.plist"]];
    if (bundleInfo[@"CFBundleIdentifier"]) recent[@"bundle"] = bundleInfo[@"CFBundleIdentifier"];
    [self.recents insertObject:recent atIndex:0];
    NSUInteger generation = ++self.generation;
    self.pendingScene = windowScene;
    g_guestScenePresented = NO;
    self.launching = YES;
    [self cancelStageReadyObserver];
    self.stageReadyReceived = NO;
    self.presenterStarted = NO;
    self.stageReadyNotification = [NSString stringWithFormat:@"jp.amania.kagura.guest.stageReady.%@", NSUUID.UUID.UUIDString];
    __weak typeof(self) weakSelf = self;
    int stageToken = 0;
    notify_register_dispatch(self.stageReadyNotification.UTF8String, &stageToken, dispatch_get_main_queue(), ^(int token) {
        __strong typeof(self) self = weakSelf;
        if (!self || self.generation != generation) return;
        self.stageReadyReceived = YES;
        uint64_t payloadState = 0;
        notify_get_state(token, &payloadState);
        KGHostLogf(@"stageReady notification received pid=%d payload=%s", self.guestPid,
                   payloadState == 1 ? "reused" : (payloadState == 2 ? "copied" : "unknown"));
        if (self.guestPid > 0 && !self.presenterStarted) [self setUpAppPresenter];
    });
    self.stageReadyToken = stageToken;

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
        [NSURL fileURLWithPath:[home stringByAppendingPathComponent:@"Documents/bindfs"]],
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
    if (home) userInfo[@"bindfsRoot"] = [home stringByAppendingPathComponent:@"Documents/bindfs"];
    userInfo[@"noExecBridge"] = @(KGRGetenv("KAGURA_APEX_NO_EXEC") != NULL);
    NSMutableDictionary *guestEnvironment = [NSMutableDictionary dictionary];
    for (NSString *key in @[@"TS_AUTO_SNOWBOARD", @"TS_AUTO_THEME"]) {
        const char *value = KGRGetenv(key.UTF8String);
        if (value && value[0]) guestEnvironment[key] = @(value);
    }
    if (guestEnvironment.count) userInfo[@"environment"] = guestEnvironment;
    userInfo[@"execProbe"] = @(KGRGetenv("KAGURA_APEX_EXEC_PROBE") != NULL);
    // Explicit opt-in integration test. Only forward this named input, never the
    // host environment wholesale (the extension has its own sandbox and HOME).
    const char *installProbe = KGRGetenv("KAGURA_SILEO_INSTALL_DEB");
    if (installProbe && installProbe[0]) {
        NSString *probePath = [NSString stringWithUTF8String:installProbe];
        if (!probePath.isAbsolutePath) probePath = [home stringByAppendingPathComponent:probePath];
        userInfo[@"sileoInstallDeb"] = probePath;
    }
    {
        NSMutableDictionary *settings = [NSMutableDictionary dictionary];
        settings[@"hostVersion"] = NSBundle.mainBundle.infoDictionary[@"CFBundleShortVersionString"] ?: @"KAGURA";
        settings[@"hostHome"] = home ?: @"";
        settings[@"applicationsPath"] = home ? [home stringByAppendingPathComponent:@"Documents/Applications"] : @"";
        settings[@"bindfsApplicationsPath"] = home ? [home stringByAppendingPathComponent:@"Documents/bindfs/var/jb/Applications"] : @"";
        settings[@"bindfsPath"] = home ? [home stringByAppendingPathComponent:@"Documents/bindfs"] : @"";
        settings[@"kaguraLibraryPath"] = home ? [home stringByAppendingPathComponent:@"Documents/Library/KAGURA"] : @"";
        settings[@"wallpaperPath"] = home ? [home stringByAppendingPathComponent:@"Documents/Library/KAGURA/Settings/wallpaper.jpg"] : @"";
        settings[@"inboxPath"] = home ? [home stringByAppendingPathComponent:@"Documents/Library/KAGURAInbox"] : @"";
        settings[@"homeStatePath"] = home ? [home stringByAppendingPathComponent:@"Documents/Library/KAGURAHome/UserApps-v2/IconState.plist"] : @"";
        Class environment = NSClassFromString(@"KGEnvironmentStore");
        if (environment) {
            NSDictionary *firmware = ((id(*)(id,SEL))objc_msgSend)(environment, sel_registerName("firmwareInfo"));
            if ([firmware isKindOfClass:NSDictionary.class])
                settings[@"firmware"] = firmware[@"version"] ?: firmware[@"iosVersion"] ?: firmware[@"release"] ?: @"Imported";
            else
                settings[@"firmware"] = @"Not imported";
            BOOL identity = ((BOOL(*)(id,SEL))objc_msgSend)(environment, sel_registerName("hasImportedIdentity"));
            settings[@"signing"] = identity ? @"Imported signing identity" : @"Not imported";
        } else {
            settings[@"firmware"] = @"Unavailable";
            settings[@"signing"] = @"Unavailable";
        }
        settings[@"ipa"] = @"Available from KAGURA host";
        settings[@"ssh"] = [NSUserDefaults.standardUserDefaults boolForKey:@"KAGURA_SSH_ENABLED"] ? @"Enabled" : @"Disabled";
        settings[@"autoPrefs"] = @(KGRGetenv("KAGURA_SETTINGS_AUTO_PREFS") != NULL);
        settings[@"autoSnowboard"] = @(KGRGetenv("KAGURA_SETTINGS_AUTO_SNOWBOARD") != NULL);
        settings[@"autoTheme"] = @(KGRGetenv("KAGURA_SETTINGS_AUTO_THEME") != NULL);
        userInfo[@"settingsConfig"] = settings;
    }
    userInfo[@"bookmarks"] = bookmarks ?: @[];
    if (self.stageReadyNotification) userInfo[@"stageReadyNotification"] = self.stageReadyNotification;
    item.userInfo = userInfo;
    KGHostLogf(@"apex userInfo keys=%@ selected=%@ container=%@ home=%@",
               userInfo.allKeys, self.selectedApp, self.selectedContainer, home);

    [extension setRequestCancellationBlock:^(NSUUID *uuid, NSError *error) {
        KGHostLogf(@"extension request cancelled: %@", error);
        dispatch_async(dispatch_get_main_queue(), ^{ if (weakSelf.generation == generation) [weakSelf tearDownGuestWindow]; });
    }];
    [extension setRequestInterruptionBlock:^(NSUUID *uuid) {
        KGHostLogf(@"extension request interrupted");
        dispatch_async(dispatch_get_main_queue(), ^{ if (weakSelf.generation == generation) [weakSelf tearDownGuestWindow]; });
    }];

    [extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *identifier) {
        dispatch_async(dispatch_get_main_queue(), ^{
        __strong typeof(self) self = weakSelf;
        if (!self || self.generation != generation) return;
        self.launching = NO;
        if (!identifier) {
            KGHostLogf(@"beginExtensionRequest failed (nil identifier)");
            [self tearDownGuestWindow];
            return;
        }
        self.requestIdentifier = identifier;
        self.guestPid = [extension pidForRequestIdentifier:identifier];
        KGHostLogf(@"guest spawned pid=%d stageReady=%d", self.guestPid, (int)self.stageReadyReceived);
        if (self.stageReadyReceived && !self.presenterStarted) {
            [self setUpAppPresenter];
            return;
        }
        // Do not wait a fixed amount of time. The appex posts stageReady after it has
        // copied the guest payload and prepared bindfs; this is the safe point to attach.
        double fallback = 8.0;
        const char *delayEnv = KGRGetenv("KAGURA_APEX_SCENE_DELAY");
        if (delayEnv) fallback = atof(delayEnv);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(fallback * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            if (self.generation == generation && !self.presenterStarted && self.guestRunning) {
                KGHostLogf(@"stageReady timeout after %.2fs; attaching fallback", fallback);
                [self setUpAppPresenter];
            }
        });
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
    self.wantsVisible = YES;
    self.guestWindow.hidden = NO;
    [self.guestWindow makeKeyAndVisible];
    KGHostLogf(@"guest window shown");
}

- (void)setUpAppPresenter {
    if (self.presenterStarted) return;
    self.presenterStarted = YES;
    [self cancelStageReadyObserver];
    KGHostLogf(@"setUpAppPresenter from %@", self.stageReadyReceived ? @"stageReady" : @"fallback");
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
                CGFloat top = 47.0;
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
    KGGuestLogf("apex layout content=%s bounds=%s host=%s screen=%s",
                NSStringFromCGRect(contentView.frame).UTF8String,
                NSStringFromCGRect(contentView.bounds).UTF8String,
                NSStringFromCGRect(self.hostContainer.view.bounds).UTF8String,
                NSStringFromCGRect(UIScreen.mainScreen.bounds).UTF8String);

    KGGuestLogf("apex presenter sceneView=%s hostView=%s window=%s",
                NSStringFromCGRect(contentView.frame).UTF8String,
                NSStringFromCGRect(self.hostContainer.view.bounds).UTF8String,
                NSStringFromCGRect(self.guestWindow.bounds).UTF8String);
    [self installHomeOverlay];
    KGGuestLogf("apex presenter after install wantsVisible=%d", (int)self.wantsVisible);
    if (self.wantsVisible) [self showGuestWindow];
    g_guestScenePresented = YES;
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

- (void)returnHomeFromGuest {
    [self returnHome];
}

- (void)returnHome {
    KGSBHSetCatalogVisible(1);
    self.wantsVisible = NO;
    [self captureGuestSnapshot];
    if (!self.guestWindow) return;
    self.guestWindow.hidden = YES;
    KGHostLogf(@"returned home; guest pid=%d still alive=%d", self.guestPid, self.guestRunning);
}

- (void)tearDownGuestWindow {
    if (!NSThread.isMainThread) {
        // FrontBoard scene teardown must run on the main thread. Calling
        // _UISceneHostingController invalidate off-main raised SIGTRAP inside
        // FrontBoard and killed the host.
        dispatch_async(dispatch_get_main_queue(), ^{ [self tearDownGuestWindow]; });
        return;
    }
    self.launching = NO;
    self.presenterStarted = NO;
    self.stageReadyReceived = NO;
    [self cancelStageReadyObserver];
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
    ++self.generation;
    // Kill before reusing the sole extension identity. Never schedule a delayed kill
    // against self.extension: it may refer to a newly launched app by then.
    if (self.extension) [self.extension _kill:SIGKILL];
    [self tearDownGuestWindow];
    self.extension = nil;
    KGHostLogf(@"guest terminated");
}

@end

BOOL KGGuestHostLaunchCurrentTarget(UIWindowScene *windowScene, NSString **errorMessage) {
    return [[KGGuestHost shared] launchOrResumeSafeInWindowScene:windowScene error:errorMessage];
}

void KGGuestHostReturnHome(void) {
    [[KGGuestHost shared] returnHome];
}
