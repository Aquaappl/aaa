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
#import "KGStatusBar.h"
#import "KGIPAInstaller.h"
#import "KGInstalledTweaks.h"
#import "KGRuntime.h"
#import "KGAppScheme.h"
#import "KGHostPaths.h"
#import "KGLocalizedText.h"
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <os/log.h>
#import <mach/mach.h>
#import <notify.h>

// The icon the launch was triggered from (home-window coordinates). Noted by the
// host at tap time, consumed once by the guest window's entrance zoom. The same
// rect is kept so returning home can zoom back into that icon.
static CGRect g_zoomSourceRect = { {0, 0}, {0, 0} };
static BOOL g_zoomSourceValid = NO;
static CGRect g_returnIconRect = { {0, 0}, {0, 0} };
static BOOL g_returnIconValid = NO;
static UIView *g_loadingOverlay = nil;
static UIView *g_launchPlaceholder = nil;
static UIImage *g_iconSnapshot = nil;

static UIImage *KGIconSnapshotImage(UIView *view) {
    if (!view || view.bounds.size.width < 2 || view.bounds.size.height < 2) return nil;
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:view.bounds.size];
    return [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        [view drawViewHierarchyInRect:view.bounds afterScreenUpdates:NO];
    }];
}
void KGGuestZoomNoteSourceIcon(UIView *iconView) {
    g_zoomSourceValid = NO;
    if (!iconView || !iconView.window) return;
    CGRect frame = [iconView convertRect:iconView.bounds toView:iconView.window];
    if (frame.size.width < 2 || frame.size.height < 2) return;
    g_zoomSourceRect = frame;
    g_returnIconRect = frame;
    g_zoomSourceValid = YES;
    g_returnIconValid = YES;
    // Snapshot the icon so the entrance zoom has real artwork to grow from even
    // though the guest app has not drawn anything yet.
    g_iconSnapshot = KGIconSnapshotImage(iconView);
}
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

// Opt-in launch-order trace (KAGURA_LAUNCH_TRACE=1): appends one short line per
// lifecycle event to tmp/kagura-launch-trace.log so a failed launch can be read
// without pulling the whole kagura.log. Trimmed in place at a small size.
void KGHostTrace(NSString *format, ...) {
    if (!KGRGetenv("KAGURA_LAUNCH_TRACE")) return;
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"tmp"];
    NSString *path = [dir stringByAppendingPathComponent:@"kagura-launch-trace.log"];
    [NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!handle) {
        [NSFileManager.defaultManager createFileAtPath:path contents:nil attributes:nil];
        handle = [NSFileHandle fileHandleForWritingAtPath:path];
    }
    if (!handle) return;
    @try {
        unsigned long long size = [handle seekToEndOfFile];
        if (size > 64 * 1024) {
            [handle truncateFileAtOffset:0];
            [handle seekToFileOffset:0];
        }
        NSString *line = [NSString stringWithFormat:@"%@%@\n",
            [NSDateFormatter localizedStringFromDate:[NSDate date] dateStyle:NSDateFormatterNoStyle
                                          timeStyle:NSDateFormatterMediumStyle], message];
        [handle writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
    } @catch (__unused NSException *e) {}
    [handle closeFile];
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

// Diagnostic: name the function that asked to leave/show a guest, so a URL-route
// regression can be traced from kagura.log without a debugger.
static NSString *KGCallerTag(void *address) {
    Dl_info info = {0};
    if (address && dladdr(address, &info) && info.dli_sname)
        return [NSString stringWithFormat:@"%s+%ld", info.dli_sname,
                info.dli_fbase ? (long)((char *)address - (char *)info.dli_fbase) : -1L];
    return @"?";
}

// ---------------------------------------------------------------------------------------------
@interface KGGuestHost () <UIGestureRecognizerDelegate>
@property (nonatomic, strong) NSExtension *extension;
@property (nonatomic, strong) UIWindow *guestWindow;
@property (nonatomic, strong) UIViewController *hostContainer;
@property (nonatomic, strong) KGSystemStatusBar *statusBar;
@property (nonatomic, strong) id hostedScene;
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
@property (nonatomic, copy) NSString *exitNotification;
@property (nonatomic, copy) NSString *urlNotification;
@property (nonatomic, copy) NSString *urlDeliveryDirectory;
@property (nonatomic, strong) NSURL *pendingURL;
@property (nonatomic) int stageReadyToken;
@property (nonatomic) BOOL stageReadyReceived;
@property (nonatomic) BOOL presenterStarted;
@property (nonatomic, copy) NSString *launchReportPath;
@property (nonatomic, copy) NSString *launchReportID;
@property (nonatomic, copy) NSString *launchReportNotification;
@property (nonatomic) int launchReportToken;
@property (nonatomic) BOOL hasLaunchReportObserver;
@property (nonatomic) BOOL failureHandled;
@property (nonatomic) BOOL repairRetry;
@property (nonatomic) BOOL repairing;
@property (nonatomic) BOOL launchTiming;
@property (nonatomic) NSTimeInterval launchStarted;
@property (nonatomic, strong) dispatch_source_t launchMonitor;
- (void)handleLaunchFailure:(NSInteger)code;
- (void)presentLaunchFailure:(NSInteger)code generation:(NSUInteger)generation scene:(UIWindowScene *)scene url:(NSURL *)url;
- (void)startLaunchMonitor:(NSUInteger)generation;
- (void)presentLaunchTimeout:(NSUInteger)generation;
- (void)finishRepair:(BOOL)ok generation:(NSUInteger)generation scene:(UIWindowScene *)scene
                 url:(NSURL *)url presenter:(UIViewController *)presenter;
// The singleton coordinates independent per-app host instances. Each child
// owns its own extension request, process, window, and callback generation.
@property (nonatomic, strong) NSMutableDictionary<NSString *, KGGuestHost *> *guestSessions;
@property (nonatomic, strong) KGGuestHost *activeSession;
@end

// Treat even our small status files as fallible input; ignore stale/malformed reports.
static NSDictionary *KGHostLaunchReport(NSString *path, NSString *requestID) {
    if (!path.length || !requestID.length) return nil;
    NSDictionary *state = [NSDictionary dictionaryWithContentsOfFile:path];
    if (![state[@"request"] isEqual:requestID] || ![state[@"stage"] isKindOfClass:NSString.class] ||
        ![state[@"code"] isKindOfClass:NSNumber.class] || ![state[@"sequence"] isKindOfClass:NSNumber.class] ||
        [state[@"sequence"] unsignedLongLongValue] == 0) return nil;
    return state;
}

// Scene attachment, not a first-frame acknowledgement.
static BOOL g_guestScenePresented = NO;
// Implemented in main.m: PC + frame-pointer walk of every thread, written to stderr/kagura.log.
extern void dump_threads_pc(void);
extern void KGHostDismissGuestLaunchWait(void);

// Identifier of the LiveProcess extension embedded in THIS host app (developer build and re-signed
// copies carry different ids). Anchored on the executable path, resolved once, no fallback.
static NSString *KGHostLiveProcessIdentifier(NSError **error) {
    static NSString *identifier; static NSError *failure; static dispatch_once_t once;
    dispatch_once(&once, ^{
        char buf[PATH_MAX]; uint32_t size = sizeof(buf);
        NSString *app = nil;
        if (_NSGetExecutablePath(buf, &size) == 0)
            app = KGHostAppBundlePathFromExecutable([NSString stringWithUTF8String:buf]);
        NSString *hostID = nil; NSError *e = nil;
        identifier = KGResolveLiveProcessExtensionIdentifier(app, &hostID, &e);
        failure = e;
        if (identifier) KGHostLogf(@"live process extension id=%@ host=%@", identifier, hostID);
        else KGHostLogf(@"live process extension unresolved: %@", e.localizedDescription);
    });
    if (!identifier && error) *error = failure;
    return identifier;
}

// The guest window is key while an app is open, so its root controller must
// also refuse the system status bar; KAGURA draws its own bar instead.
@interface KGGuestRootViewController : UIViewController
@end
@implementation KGGuestRootViewController
- (BOOL)prefersStatusBarHidden { return YES; }
- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }
// No bottom deferral: iOS swallows the first swipe instead of delivering it, so
// the gesture zone sits just above the system's home-indicator strip.
- (UIRectEdge)preferredScreenEdgesDeferringSystemGestures { return UIRectEdgeNone; }
- (UIViewController *)childForScreenEdgesDeferringSystemGestures { return nil; }
@end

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
    if (self == [KGGuestHost shared]) return self.activeSession.guestRunning;
    return self.guestPid > 0 && getpgid(self.guestPid) > 0;
}

- (BOOL)guestVisible {
    if (self == [KGGuestHost shared]) return self.activeSession.guestVisible;
    return self.guestWindow != nil && !self.guestWindow.hidden;
}
- (UIViewController *)guestPresentationController {
    if (self == [KGGuestHost shared]) return self.activeSession.guestPresentationController;
    return self.guestVisible ? self.hostContainer : nil;
}
- (void)cancelStageReadyObserver {
    if (self.stageReadyToken) {
        notify_cancel(self.stageReadyToken);
        self.stageReadyToken = 0;
    }
    self.stageReadyNotification = nil;
}

- (NSArray<NSDictionary *> *)sessions {
    if (self == [KGGuestHost shared]) {
        NSMutableArray *result = [NSMutableArray array];
        for (NSDictionary *entry in self.recents) {
            NSMutableDictionary *row = [entry mutableCopy];
            NSString *key = [NSString stringWithFormat:@"%@:%@", row[@"app"], row[@"container"]];
            KGGuestHost *session = self.guestSessions[key];
            row[@"state"] = session.launching ? @"launching" : (session.guestRunning ? @"running" : @"stopped");
            row[@"visible"] = @(session == self.activeSession && session.guestVisible);
            [result addObject:row];
        }
        return result;
    }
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
    return [self launchTarget:target inWindowScene:scene pendingURL:nil error:errorMessage];
}

- (BOOL)launchTarget:(NSString *)target inWindowScene:(UIWindowScene *)scene pendingURL:(NSURL *)url error:(NSString **)errorMessage {
    NSArray *parts = [target componentsSeparatedByString:@":"];
    if (parts.count < 2 || ![parts[0] length] || ![parts[1] length]) {
        if (errorMessage) *errorMessage = @"Invalid app target";
        return NO;
    }
    for (KGGuestHost *session in [KGGuestHost shared].guestSessions.allValues) {
        if (session.repairing) {
            if (errorMessage) *errorMessage = KGLocalizedText(@"The app is being repaired. Please wait for it to finish.", nil);
            return NO;
        }
    }
    if ([KGIPAInstaller isPreparingApps]) {
        if (errorMessage) *errorMessage = KGLocalizedText(@"The app is being prepared. Please wait for it to finish.", nil);
        return NO;
    }
    if (self != [KGGuestHost shared])
        return [self launchApp:parts[0] container:parts[1] name:parts.count > 2 ? parts[2] : [parts[0] stringByDeletingPathExtension] scene:scene error:errorMessage];
    NSString *key = [NSString stringWithFormat:@"%@:%@", parts[0], parts[1]];
    if (!self.guestSessions) self.guestSessions = [NSMutableDictionary dictionary];
    KGGuestHost *next = self.guestSessions[key];
    if (!next) { next = [KGGuestHost new]; self.guestSessions[key] = next; }
    if (!self.recents) self.recents = [NSMutableArray array];
    // Children update the same recents list; snapshot selection uses identity.
    next.recents = self.recents;
    KGGuestHost *previous = self.activeSession;
    if (next.guestRunning && next.hostingController) {
        // The target is already hosted: bring it forward and hand the URL to the
        // live process instead of restarting it.
        if (previous != next) {
            [previous prepareForDirectSwitch];
            self.activeSession = next;
        }
        [next showGuestWindow];
        if (url) [next deliverURL:url];
        return YES;
    }
    if (previous != next) {
        [previous prepareForDirectSwitch];
        self.activeSession = next;
    }
    if (url) next.pendingURL = url;
    if (next.repairing || [KGIPAInstaller isPreparingApps]) {
        if (errorMessage) *errorMessage = KGLocalizedText(@"The app is being prepared. Try again once it finishes.", nil);
        return NO;
    }
    next.repairRetry = NO;
    BOOL ok = [next launchApp:parts[0] container:parts[1] name:parts.count > 2 ? parts[2] : [parts[0] stringByDeletingPathExtension] scene:scene error:errorMessage];
    // launchApp tears down the previous request, which also clears pendingURL.
    // Restore the URL that this launch was asked to deliver.
    if (ok && url && !next.pendingURL) next.pendingURL = url;
    if (!ok && previous != next) {
        self.activeSession = previous;
        if (previous.guestRunning && previous.hostingController) [previous showGuestWindow];
    }
    return ok;
}

- (BOOL)deliverURL:(NSURL *)url {
    if (!url || !self.guestRunning || !self.urlDeliveryDirectory.length || !self.urlNotification.length) {
        KGHostLogf(@"url: cannot deliver running=%d dir=%d note=%d",
                   (int)self.guestRunning, (int)(self.urlDeliveryDirectory.length > 0),
                   (int)(self.urlNotification.length > 0));
        return NO;
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtPath:self.urlDeliveryDirectory withIntermediateDirectories:YES attributes:nil error:nil]) return NO;
    // The guest sandbox cannot delete files here, so unconsumed deliveries would
    // be replayed on every later notification. Drop leftovers before writing the
    // next one; the guest also keeps its own consumed-name set.
    for (NSString *name in [fm contentsOfDirectoryAtPath:self.urlDeliveryDirectory error:nil]) {
        NSString *stale = [self.urlDeliveryDirectory stringByAppendingPathComponent:name];
        NSDate *modified = [[fm attributesOfItemAtPath:stale error:nil] objectForKey:NSFileModificationDate];
        if (modified && -modified.timeIntervalSinceNow > 10.0) [fm removeItemAtPath:stale error:nil];
    }
    NSDictionary *payload = @{@"url": url.absoluteString ?: @"",
                              @"source": NSBundle.mainBundle.bundleIdentifier ?: @"host"};
    NSData *data = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    if (!data.length) return NO;
    NSString *path = [self.urlDeliveryDirectory stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@.json", NSUUID.UUID.UUIDString]];
    if (![data writeToFile:path atomically:YES]) {
        KGHostLogf(@"url: delivery write failed %@", path);
        return NO;
    }
    uint32_t status = notify_post(self.urlNotification.UTF8String);
    KGHostLogf(@"url: delivered %@://%@/… status=%u", url.scheme ?: @"?", url.host ?: @"", status);
    return status == NOTIFY_STATUS_OK;
}

- (void)terminateTarget:(NSString *)target completion:(void (^)(BOOL, NSString *))completion {
    NSArray *parts = [target componentsSeparatedByString:@":"];
    if (self != [KGGuestHost shared] || parts.count < 2) { completion(NO, KGLocalizedText(@"This app is not valid.", nil)); return; }
    NSString *key = [NSString stringWithFormat:@"%@:%@", parts[0], parts[1]];
    KGGuestHost *session = self.guestSessions[key];
    if (session.launching) { completion(NO, KGLocalizedText(@"It is launching. Try again in a moment.", nil)); return; }
    if (session.guestRunning) {
        if (!session.exitNotification || notify_post(session.exitNotification.UTF8String) != NOTIFY_STATUS_OK) {
            completion(NO, KGLocalizedText(@"The quit request could not be sent.", nil)); return;
        }
    }
    [self checkTerminationOfSession:session key:key parts:parts remaining:25 completion:completion];
}

- (void)checkTerminationOfSession:(KGGuestHost *)session key:(NSString *)key parts:(NSArray *)parts
                         remaining:(NSUInteger)remaining completion:(void (^)(BOOL, NSString *))completion {
    if (session.guestRunning) {
        if (!remaining) { completion(NO, KGLocalizedText(@"The app did not confirm that it quit.", nil)); return; }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 5), dispatch_get_main_queue(), ^{
            [self checkTerminationOfSession:session key:key parts:parts remaining:remaining - 1 completion:completion];
        });
        return;
    }
    if (self.guestSessions[key] == session) {
        [session tearDownGuestWindow];
        if (session == self.activeSession) self.activeSession = nil;
        [self.guestSessions removeObjectForKey:key];
        for (NSDictionary *row in [self.recents copy]) {
            if ([row[@"app"] isEqual:parts[0]] && [row[@"container"] isEqual:parts[1]]) [self.recents removeObject:row];
        }
    }
    completion(YES, nil);
}

- (void)captureGuestSnapshot {
    if (self == [KGGuestHost shared]) { [self.activeSession captureGuestSnapshot]; return; }
    if (!self.guestVisible || !self.hostingController) return;
    UIView *surface = self.hostingController.sceneViewController.view;
    if (CGRectIsEmpty(surface.bounds)) return;
    // Never capture UIApplication windows: those include the home and switcher.
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:surface.bounds.size];
    __block BOOL captured = NO;
    UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *context) {
        captured = [surface drawViewHierarchyInRect:surface.bounds afterScreenUpdates:NO];
    }];
    if (captured) for (NSMutableDictionary *row in self.recents) {
        if ([row[@"app"] isEqual:self.selectedApp] && [row[@"container"] isEqual:self.selectedContainer]) {
            row[@"snapshot"] = image;
            break;
        }
    }
}

- (BOOL)launchOrResumeInWindowScene:(UIWindowScene *)windowScene error:(NSString **)errorMessage {
    const char *target = KGRGetenv("KAGURA_GUEST_TARGET");
    NSString *targetString = target ? @(target) : @"Sileo.app:SileoData:Sileo";
    return [self launchTarget:targetString inWindowScene:windowScene error:errorMessage];
}

- (BOOL)launchOrResumeSafeInWindowScene:(UIWindowScene *)windowScene error:(NSString **)errorMessage {
    // A thrown NSException here used to abort the whole host (SIGABRT in
    // objc_exception_throw under the startHomeInScene autolaunch block).
    KGHostTrace(@"launch %@", self.selectedApp ?: @"?");
    @try {
        return [self launchOrResumeInWindowScene:windowScene error:errorMessage];
    } @catch (NSException *exception) {
        KGHostLogf(@"launchOrResume threw %@: %@\n%@", exception.name, exception.reason, exception.callStackSymbols);
        KGHostTrace(@"throw %@", exception.reason ?: exception.name);
        if (errorMessage) *errorMessage = exception.reason ?: exception.name;
        self.launching = NO;
        return NO;
    }
}

// The scene is presented before the guest has drawn its first frame, so an
// extension request that ends (cancel or interrupt) must not tear down the
// window that is still showing the guest's launch screen. Only a request that
// ends while nothing has been presented may close the guest.
- (void)noteExtensionRequestEnded:(NSString *)reason {
    NSString *app = self.selectedApp ?: @"(none)";
    if (g_guestScenePresented) {
        KGHostLogf(@"extension request ended (%@) for %@ while its scene is presented; keeping the window", reason, app);
        return;
    }
    KGHostLogf(@"extension request ended (%@) for %@ before the scene was presented; closing the guest", reason, app);
    [self terminateGuest];
}

- (BOOL)launchApp:(NSString *)wantedApp container:(NSString *)wantedContainer name:(NSString *)name scene:(UIWindowScene *)windowScene error:(NSString **)errorMessage {
    self.launchTiming = KGRGetenv("KAGURA_LAUNCH_TIMING") != NULL;
    self.launchStarted = NSProcessInfo.processInfo.systemUptime;
    if ([KGIPAInstaller isPreparingApps]) {
        if (errorMessage) *errorMessage = KGLocalizedText(@"The app is being prepared.", nil);
        return NO;
    }
    if (!windowScene) {
        if (errorMessage) *errorMessage = @"No window scene to host the guest in";
        return NO;
    }
    KGSBHSetCatalogVisible(0);
    self.wantsVisible = YES;
    BOOL same = [self.selectedApp isEqual:wantedApp] && [self.selectedContainer isEqual:wantedContainer];
    if (same && self.launching) return YES;
    if (same && self.guestRunning && self.hostingController) {
        for (NSMutableDictionary *row in [self.recents copy]) {
            if ([row[@"app"] isEqual:wantedApp] && [row[@"container"] isEqual:wantedContainer]) {
                [self.recents removeObject:row];
                [self.recents insertObject:row atIndex:0];
                break;
            }
        }
        [self showGuestWindow];
        return YES;
    }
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
    BOOL ipa = [NSFileManager.defaultManager fileExistsAtPath:[bundlePath stringByAppendingPathComponent:@"LCAppInfo.plist"]];
    if ([wantedApp hasPrefix:@"Sileo"] && [NSFileManager.defaultManager fileExistsAtPath:
        [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"SileoPayload"]]) ipa = NO;
    BOOL preparedIPA = ipa && [KGIPAInstaller installedAppIsPreparedAtPath:bundlePath];
    if (self.launchTiming) KGHostLogf(@"[launch-timing] host preparation=%.3f preparedIPA=%d",
        NSProcessInfo.processInfo.systemUptime - self.launchStarted, preparedIPA);
    NSDictionary *bundleInfo = [NSDictionary dictionaryWithContentsOfFile:
        [bundlePath stringByAppendingPathComponent:@"Info.plist"]];
    if (bundleInfo[@"CFBundleIdentifier"]) recent[@"bundle"] = bundleInfo[@"CFBundleIdentifier"];
    [self.recents insertObject:recent atIndex:0];
    NSUInteger generation = ++self.generation;
    self.pendingScene = windowScene;
    self.failureHandled = NO;
    if (ipa && !preparedIPA) {
        // Legacy installs migrate explicitly off-main; never copy a binary on tap.
        self.launching = YES;
        dispatch_async(dispatch_get_main_queue(), ^{ [self handleLaunchFailure:1]; });
        return YES;
    }
    g_guestScenePresented = NO;
    self.launching = YES;
    [self cancelStageReadyObserver];
    self.stageReadyReceived = NO;
    self.presenterStarted = NO;
    self.stageReadyNotification = [NSString stringWithFormat:@"jp.amania.kagura.guest.stageReady.%@", NSUUID.UUID.UUIDString];
    self.exitNotification = [NSString stringWithFormat:@"jp.amania.kagura.guest.exit.%@", NSUUID.UUID.UUIDString];
    self.urlNotification = [NSString stringWithFormat:@"jp.amania.kagura.guest.url.%@", NSUUID.UUID.UUIDString];
    self.urlDeliveryDirectory = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/URLDelivery"]
        stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    self.launchReportID = NSUUID.UUID.UUIDString;
    NSString *reports = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/Library/KAGURA/LaunchReports"];
    [NSFileManager.defaultManager createDirectoryAtPath:reports withIntermediateDirectories:YES attributes:nil error:nil];
    self.launchReportPath = [reports stringByAppendingPathComponent:[self.launchReportID stringByAppendingPathExtension:@"plist"]];
    self.launchReportNotification = [@"jp.amania.kagura.launch." stringByAppendingString:self.launchReportID];
    __weak typeof(self) weakSelf = self;
    int reportToken = 0;
    if (notify_register_dispatch(self.launchReportNotification.UTF8String, &reportToken, dispatch_get_main_queue(), ^(int token) {
        KGGuestHost *session = weakSelf;
        if (!session || session.generation != generation) return;
        NSDictionary *state = KGHostLaunchReport(session.launchReportPath, session.launchReportID);
        if ([state[@"request"] isEqual:session.launchReportID] && [state[@"stage"] isEqual:@"failed"])
            [session handleLaunchFailure:[state[@"code"] integerValue]];
    }) == NOTIFY_STATUS_OK) { self.launchReportToken = reportToken; self.hasLaunchReportObserver = YES; }
    int stageToken = 0;
    notify_register_dispatch(self.stageReadyNotification.UTF8String, &stageToken, dispatch_get_main_queue(), ^(int token) {
        __strong typeof(self) self = weakSelf;
        if (!self || self.generation != generation) return;
        self.stageReadyReceived = YES;
        uint64_t payloadState = 0;
        notify_get_state(token, &payloadState);
        KGHostLogf(@"stageReady notification received pid=%d payload=%s", self.guestPid,
                   payloadState == 1 ? "reused" : (payloadState == 2 ? "copied" : (payloadState == 3 ? "FAILED" : "unknown")));
        if (payloadState == 3) {
            // The extension refused to load the guest (signing could not be guaranteed).
            // Do not attach an empty scene; the reason is in the extension log.
            KGHostLogf(@"guest launch aborted by the extension (signature gate)");
            NSDictionary *state = KGHostLaunchReport(self.launchReportPath, self.launchReportID);
            NSInteger code = [state[@"request"] isEqual:self.launchReportID] ? [state[@"code"] integerValue] : 0;
            [self handleLaunchFailure:code];
            return;
        }
        if (self.guestPid > 0 && !self.presenterStarted) [self setUpAppPresenter];
    });
    self.stageReadyToken = stageToken;

    NSError *error = nil;
    NSString *extensionIdentifier = KGHostLiveProcessIdentifier(&error);
    NSExtension *extension = extensionIdentifier ? [NSClassFromString(@"NSExtension") extensionWithIdentifier:extensionIdentifier error:&error] : nil;
    if (!extension) {
        self.launching = NO;
        if (errorMessage) *errorMessage = error.localizedDescription ?: @"Extension not found";
        KGHostLogf(@"extension lookup failed: %@", error);
        [self handleLaunchFailure:0];
        return YES;
    }
    self.extension = extension;
    extension.preferredLanguages = @[];

    [self createGuestWindowInWindowScene:windowScene];

    KGHostLogf(@"apex target app=%@ container=%@", self.selectedApp, self.selectedContainer);

    NSMutableArray *bookmarks = [NSMutableArray array];
    // LCBootstrap rewrites HOME when it prepares a guest; NSHomeDirectory()
    // then points at /var/mobile and every staged path is wrong. Use the
    // snapshot taken at constructor time.
    extern char g_sbhHostHome[1024];
    NSString *home = g_sbhHostHome[0] ? @(g_sbhHostHome) : NSHomeDirectory();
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
    userInfo[@"preparedIPA"] = @(preparedIPA);
    userInfo[@"hostIdentifier"] = NSBundle.mainBundle.bundleIdentifier ?: @"";
    if (preparedIPA) {
        NSDictionary *receipt = [NSDictionary dictionaryWithContentsOfFile:[bundlePath stringByAppendingPathComponent:@".kagura-prepared.plist"]];
        userInfo[@"preparedGeneration"] = receipt[@"generation"];
    }
    userInfo[@"launchTiming"] = @(KGRGetenv("KAGURA_LAUNCH_TIMING") != NULL);
    userInfo[@"launchReportID"] = self.launchReportID;
    userInfo[@"launchReportPath"] = self.launchReportPath;
    userInfo[@"launchReportNotification"] = self.launchReportNotification;
    if (self.selectedContainer) userInfo[@"selectedContainer"] = self.selectedContainer;
    userInfo[@"hostUrlScheme"] = @"sbhost";
    if (home) userInfo[@"lcHomePath"] = home;
    if (home) userInfo[@"bindfsRoot"] = [home stringByAppendingPathComponent:@"Documents/bindfs"];
    userInfo[@"noExecBridge"] = @(KGRGetenv("KAGURA_APEX_NO_EXEC") != NULL);
    // A/B diagnostic: disable the launch fast path (payload reuse and the
    // signing receipt) to compare against the pre-optimisation behaviour.
    userInfo[@"guestReset"] = @(KGRGetenv("KAGURA_GUEST_RESET") != NULL);
    // Opt-in diagnostics for guest-side resource pressure (descriptor counts).
    userInfo[@"guestDiagnostics"] = @(KGRGetenv("KAGURA_GUEST_DIAG") != NULL);
    userInfo[@"newTermProbe"] = @(KGRGetenv("KAGURA_NEWTERM_PROBE") != NULL);
    userInfo[@"execProbe"] = @(KGRGetenv("KAGURA_APEX_EXEC_PROBE") != NULL);
    userInfo[@"sileoJIT"] = @(KGRGetenv("KAGURA_SILEO_JIT") != NULL);
    userInfo[@"sileoJITProbe"] = @(KGRGetenv("KAGURA_SILEO_JIT_PROBE") != NULL);
    // Explicit opt-in integration test. Only forward this named input, never the
    // host environment wholesale (the extension has its own sandbox and HOME).
    const char *installProbe = KGRGetenv("KAGURA_SILEO_INSTALL_DEB");
    if (installProbe && installProbe[0]) {
        NSString *probePath = [NSString stringWithUTF8String:installProbe];
        if (!probePath.isAbsolutePath) probePath = [home stringByAppendingPathComponent:probePath];
        userInfo[@"sileoInstallDeb"] = probePath;
    }
    const char *urlProbe = KGRGetenv("KAGURA_GUEST_URL_SELFTEST");
    if (urlProbe && urlProbe[0]) {
        // The extension does not inherit the host environment, so an explicit URL
        // hook test has to travel with the request.
        userInfo[@"urlSelftest"] = @(urlProbe);
        const char *at = KGRGetenv("KAGURA_GUEST_URL_SELFTEST_AT");
        if (at && at[0]) userInfo[@"urlSelftestAt"] = @(at);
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
        // The settings guest cannot write the host container directly, so it
        // stages the chosen image in a tree both sides can access and the host
        // moves it into wallpaperPath.
        settings[@"wallpaperImportPaths"] = home ? @[
            [home stringByAppendingPathComponent:@"Documents/bindfs/var/jb/var/tmp/kagura-wallpaper.jpg"],
            [home stringByAppendingPathComponent:@"Documents/Tweaks/kagura-wallpaper.jpg"],
        ] : @[];
        settings[@"liveWallpaperPath"] = home ? [home stringByAppendingPathComponent:
            @"Documents/Library/KAGURA/Settings/live-wallpaper.mp4"] : @"";
        settings[@"liveWallpaperImportPaths"] = home ? @[
            [home stringByAppendingPathComponent:@"Documents/bindfs/var/jb/var/tmp/kagura-live-wallpaper.mp4"],
            [home stringByAppendingPathComponent:@"Documents/Tweaks/kagura-live-wallpaper.mp4"],
        ] : @[];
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
        settings[@"hostUrlScheme"] = KGAppURLScheme();
        settings[@"autoPrefs"] = @(KGRGetenv("KAGURA_SETTINGS_AUTO_PREFS") != NULL);
        userInfo[@"settingsConfig"] = settings;
    }
    // The appex patches guest binaries in place (exec→dylib) and must re-sign
    // them with the SAME team the extension itself is signed by. It cannot read
    // this process's keychain item, so hand over the imported identity. Debug
    // builds fall back to the bundled developer identity, which keeps the
    // identity gate able to re-sign guest trees on developer installs.
    {
        Class environment = NSClassFromString(@"KGEnvironmentStore");
        NSDictionary *signing = nil;
        BOOL imported = NO;
        if (environment) {
            NSDictionary *creds = ((NSDictionary *(*)(id, SEL))objc_msgSend)
                (environment, sel_registerName("signingCredentials"));
            if ([creds isKindOfClass:NSDictionary.class]) { signing = creds; imported = YES; }
        }
        if (!signing) signing = [KGIPAInstaller debugFallbackSigningCredentials];
        KGHostLogf(@"apex signing handover imported=%d fallback=%d bytes=%lu", imported,
                   signing != nil, (unsigned long)[signing[@"p12"] length]);
        if (signing) {
            userInfo[@"signingP12"] = signing[@"p12"];
            userInfo[@"signingPass"] = signing[@"password"];
            if (signing[@"info"][@"expires"]) userInfo[@"signingExpires"] = signing[@"info"][@"expires"];
        }
    }
    userInfo[@"bookmarks"] = bookmarks ?: @[];
    if (self.stageReadyNotification) userInfo[@"stageReadyNotification"] = self.stageReadyNotification;
    if (self.exitNotification) userInfo[@"exitNotification"] = self.exitNotification;
    if (self.urlNotification) userInfo[@"urlNotification"] = self.urlNotification;
    if (self.urlDeliveryDirectory) userInfo[@"urlDeliveryDirectory"] = self.urlDeliveryDirectory;
    uint16_t urlBridgePort = KGHostURLBridgePort();
    if (urlBridgePort > 0) userInfo[@"urlBridgePort"] = @(urlBridgePort);
    item.userInfo = userInfo;
    KGHostLogf(@"apex userInfo keys=%@ selected=%@ container=%@ home=%@",
               userInfo.allKeys, self.selectedApp, self.selectedContainer, home);

    [extension setRequestCancellationBlock:^(NSUUID *uuid, NSError *error) {
        KGHostLogf(@"extension request cancelled: %@", error);
        KGHostTrace(@"cancel %@ presented=%d", weakSelf.selectedApp ?: @"?", (int)g_guestScenePresented);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (weakSelf.generation != generation) return;
            if (weakSelf.launching || weakSelf.launchMonitor) [weakSelf handleLaunchFailure:0];
            else [weakSelf noteExtensionRequestEnded:@"cancelled"];
        });
    }];
    [extension setRequestInterruptionBlock:^(NSUUID *uuid) {
        pid_t interruptedPid = weakSelf.guestPid;
        errno = 0;
        int processResult = interruptedPid > 0 ? kill(interruptedPid, 0) : -1;
        int processError = interruptedPid > 0 ? errno : ESRCH;
        errno = 0;
        pid_t processGroup = interruptedPid > 0 ? getpgid(interruptedPid) : -1;
        int processGroupError = interruptedPid > 0 ? errno : ESRCH;
        KGHostLogf(@"extension request interrupted pid=%d processCheck=%d errno=%d",
                   interruptedPid, processResult, processError);
        KGHostTrace(@"interrupt %@ presented=%d pid=%d processCheck=%d errno=%d pgid=%d pgidErrno=%d",
                    weakSelf.selectedApp ?: @"?", (int)g_guestScenePresented,
                    interruptedPid, processResult, processError, processGroup, processGroupError);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (weakSelf.generation != generation) return;
            if (weakSelf.launching || weakSelf.launchMonitor) [weakSelf handleLaunchFailure:0];
            else [weakSelf noteExtensionRequestEnded:@"interrupted"];
        });
    }];

    [extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *identifier) {
        dispatch_async(dispatch_get_main_queue(), ^{
        __strong typeof(self) self = weakSelf;
        if (!self || self.generation != generation) {
            pid_t pid = identifier ? [extension pidForRequestIdentifier:identifier] : 0;
            if (pid > 0) kill(pid, SIGKILL);
            return;
        }
        self.launching = NO;
        if (!identifier) {
            KGHostLogf(@"beginExtensionRequest failed (nil identifier)");
            [self handleLaunchFailure:0];
            return;
        }
        self.requestIdentifier = identifier;
        self.guestPid = [extension pidForRequestIdentifier:identifier];
        if (self.guestPid <= 0) { [self handleLaunchFailure:0]; return; }
        [self startLaunchMonitor:generation];
        KGHostLogf(@"guest spawned pid=%d stageReady=%d", self.guestPid, (int)self.stageReadyReceived);
        if (self.launchTiming) KGHostLogf(@"[launch-timing] pid acquired=%.3f", NSProcessInfo.processInfo.systemUptime - self.launchStarted);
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
    // A higher level makes the guest scene stop rendering under this host — the
    // home button overlay lives in the home window and is raised per-launch below.
    window.windowLevel = UIWindowLevelNormal;
    UIViewController *container = [KGGuestRootViewController new];
    container.view.backgroundColor = [UIColor blackColor];
    window.rootViewController = container;
    self.hostContainer = container;
    self.guestWindow = window;

    // The home-bar replication that used to live here never received touches on
    // device. The guest is controlled from a fixed toolbar under its content
    // instead (see KGHomeButtonInstallBottomBar).
}

static UIView *g_launchZoomOverlay = nil;
static UIView *g_launchZoomBackdrop = nil;
static BOOL g_launchZoomActive = NO;
static NSUInteger g_launchZoomGeneration = 0;
static void KGGuestStartLaunchScreen(UIView *host, CGRect from, NSUInteger generation);
void KGGuestEndLaunchZoom(void);

// The launch transition starts on the HOME window, at tap time, with the tapped
// icon growing out of its slot. The guest window cannot show anything yet, so
// without this the first visible thing was the spinner.
void KGGuestBeginLaunchZoom(UIView *iconView) {
    if (!iconView || !iconView.window) return;
    UIView *host = iconView.window;
    CGRect from = [iconView convertRect:iconView.bounds toView:host];
    if (from.size.width < 2 || from.size.height < 2) return;

    // Delay the black launch screen slightly. A resume shows the guest window
    // almost immediately and calls KGGuestEndLaunchZoom first, cancelling this —
    // so a resume keeps its own content zoom and never flashes black.
    NSUInteger generation = ++g_launchZoomGeneration;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.10 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (generation != g_launchZoomGeneration) return;
        KGGuestStartLaunchScreen(host, from, generation);
    });
}

static void KGGuestStartLaunchScreen(UIView *host, CGRect from, NSUInteger generation) {

    // Pitch-black launch screen: the home disappears immediately.
    [g_launchZoomBackdrop removeFromSuperview];
    UIView *backdrop = [[UIView alloc] initWithFrame:host.bounds];
    backdrop.backgroundColor = UIColor.blackColor;
    backdrop.alpha = 0;
    backdrop.userInteractionEnabled = NO;
    [host addSubview:backdrop];
    [host bringSubviewToFront:backdrop];
    g_launchZoomBackdrop = backdrop;
    g_launchZoomActive = YES;
    [UIView animateWithDuration:0.18 animations:^{ backdrop.alpha = 1; }];

    // The icon grows as an icon — a rounded square moving toward the middle —
    // never stretched into a full-screen background, then dissolves into black.
    UIImage *art = g_iconSnapshot;
    if (art) {
        UIImageView *image = [[UIImageView alloc] initWithImage:art];
        image.contentMode = UIViewContentModeScaleAspectFill;
        image.frame = from;
        image.layer.cornerRadius = 22.0;
        image.layer.cornerCurve = kCACornerCurveContinuous;
        image.clipsToBounds = YES;
        image.userInteractionEnabled = NO;
        [host addSubview:image];
        [host bringSubviewToFront:image];
        CGSize screen = host.bounds.size;
        CGFloat grow = MIN(screen.width, screen.height) * 0.62;
        [UIView animateWithDuration:0.5 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:0.4
                            options:UIViewAnimationOptionCurveEaseOut animations:^{
            image.frame = CGRectMake((screen.width - grow) / 2.0, (screen.height - grow) / 2.0, grow, grow);
            image.layer.cornerRadius = grow * 0.22;
        } completion:^(BOOL finished) {
            [UIView animateWithDuration:0.22 animations:^{ image.alpha = 0; }
                             completion:^(BOOL done) { [image removeFromSuperview]; }];
        }];
    }

    // Spinner springs in once the icon has settled away.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (!g_launchZoomActive || g_launchZoomBackdrop != backdrop) return;
        UIVisualEffectView *card = [[UIVisualEffectView alloc] initWithEffect:
            [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemThickMaterialDark]];
        card.frame = CGRectMake((backdrop.bounds.size.width - 84.0) / 2.0,
                                (backdrop.bounds.size.height - 84.0) / 2.0, 84.0, 84.0);
        card.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin |
                                UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleBottomMargin;
        card.layer.cornerRadius = 20.0;
        card.layer.cornerCurve = kCACornerCurveContinuous;
        card.clipsToBounds = YES;
        UIActivityIndicatorView *spinner = [[UIActivityIndicatorView alloc]
            initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleLarge];
        spinner.color = UIColor.whiteColor;
        spinner.translatesAutoresizingMaskIntoConstraints = NO;
        [card.contentView addSubview:spinner];
        [NSLayoutConstraint activateConstraints:@[
            [spinner.centerXAnchor constraintEqualToAnchor:card.contentView.centerXAnchor],
            [spinner.centerYAnchor constraintEqualToAnchor:card.contentView.centerYAnchor],
        ]];
        [spinner startAnimating];
        card.alpha = 0;
        card.transform = CGAffineTransformMakeScale(0.7, 0.7);
        [backdrop addSubview:card];
        [UIView animateWithDuration:0.4 delay:0 usingSpringWithDamping:0.7 initialSpringVelocity:0.4
                            options:0 animations:^{
            card.alpha = 1;
            card.transform = CGAffineTransformIdentity;
        } completion:nil];
    });

    // Never leave the black cover stuck if the launch fails or stalls.
    __weak UIView *weakBackdrop = backdrop;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (g_launchZoomBackdrop == weakBackdrop && generation == g_launchZoomGeneration) {
            KGGuestEndLaunchZoom();
        }
    });
}

void KGGuestEndLaunchZoom(void) {
    g_launchZoomGeneration++;
    g_launchZoomActive = NO;
    UIView *overlay = g_launchZoomOverlay;
    UIView *backdrop = g_launchZoomBackdrop;
    g_launchZoomOverlay = nil;
    g_launchZoomBackdrop = nil;
    if (backdrop) {
        [UIView animateWithDuration:0.2 animations:^{ backdrop.alpha = 0; }
                         completion:^(BOOL finished) { [backdrop removeFromSuperview]; }];
    }
    if (!overlay) return;
    [UIView animateWithDuration:0.2 animations:^{ overlay.alpha = 0; }
                     completion:^(BOOL finished) { [overlay removeFromSuperview]; }];
}

BOOL KGGuestLaunchZoomActive(void) {
    return g_launchZoomActive;
}

static void KGHideLaunchPlaceholder(void) {
    UIView *holder = g_launchPlaceholder;
    g_launchPlaceholder = nil;
    if (!holder) return;
    [UIView animateWithDuration:0.25 animations:^{ holder.alpha = 0; }
                     completion:^(BOOL finished) { [holder removeFromSuperview]; }];
}

static void KGHideLoadingOverlay(void) {
    UIView *overlay = g_loadingOverlay;
    if (!overlay || overlay.hidden) return;
    [UIView animateWithDuration:0.2 animations:^{
        overlay.alpha = 0;
        overlay.transform = CGAffineTransformMakeScale(0.85, 0.85);
    } completion:^(BOOL finished) {
        overlay.hidden = YES;
        overlay.transform = CGAffineTransformIdentity;
        [overlay removeFromSuperview];
    }];
}

- (void)configureStatusBar {
    if (!self.statusBar) return;
    if (self.hostingController) self.statusBar.samplingView = self.hostingController.sceneViewController.view;
    id scene = self.hostedScene;
    if (!scene) return;
    __weak id weakScene = scene;
    self.statusBar.styleProvider = ^NSInteger {
        @try {
            id liveScene = weakScene;
            id settings = liveScene ? [liveScene valueForKey:@"clientSettings"] : nil;
            id style = settings ? [settings valueForKey:@"statusBarStyle"] : nil;
            return [style integerValue] == 1 ? 1 : 0;
        } @catch (__unused NSException *exception) {
            return 0;
        }
    };
}

- (void)showGuestWindow {
    if (!self.guestWindow) return;
    KGHostLogf(@"showGuestWindow app=%@ caller=%@", self.selectedApp, KGCallerTag(__builtin_return_address(0)));
    self.wantsVisible = YES;
    [[NSNotificationCenter defaultCenter] postNotificationName:@"KGGuestDidShowNotification" object:self];
    UIWindow *guest = self.guestWindow;
    guest.hidden = NO;
    [guest makeKeyAndVisible];
    [guest.rootViewController setNeedsUpdateOfScreenEdgesDeferringSystemGestures];
    KGHostLogf(@"guest window shown level=%.1f key=%d deferral=%lu root=%@",
               guest.windowLevel, guest.isKeyWindow,
               (unsigned long)guest.rootViewController.preferredScreenEdgesDeferringSystemGestures,
               NSStringFromClass(guest.rootViewController.class));
    // The home screen's bar is behind this window, so the guest gets its own
    // copy of the same real status bar. Guest apps declare the default (dark)
    // style, so the text is dark until an app asks otherwise.
    if (!self.statusBar) {
        self.statusBar = [KGSystemStatusBar installInView:guest];
    }
    [self configureStatusBar];
    [self.statusBar refresh];
    [guest bringSubviewToFront:self.statusBar];

    // Always discard the launch screen (and any pending delayed start) the moment
    // the guest window is up; otherwise a resume could leave the black cover with
    // its spinner sitting on the home window.
    BOOL hadLaunchScreen = KGGuestLaunchZoomActive();
    KGGuestEndLaunchZoom();

    if (g_guestScenePresented) {
        // Resume: the guest already has content, so grow the window itself out
        // of the icon. No launch screen, no spinner.
        [self playLaunchZoomFromNotedIcon];
        return;
    }
    if (hadLaunchScreen) {
        // First launch: the black screen + spinner already covered the wait.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.05 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ [self showLoadingOverlay]; });
        return;
    }
    UIView *content = guest.rootViewController.view;
    if (g_zoomSourceValid && content) [self installLaunchPlaceholderInContent:content];
    if (g_zoomSourceValid) {
        [self playLaunchZoomFromNotedIcon];
    } else {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.1 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ [self showLoadingOverlay]; });
    }
}

// While the guest scene has not painted anything, the window would be an empty
// black rectangle; the zoom then looks like nothing happened. Cover it with the
// tapped icon's artwork so the growth reads as an app opening.
- (void)installLaunchPlaceholderInContent:(UIView *)content {
    [g_launchPlaceholder removeFromSuperview];
    UIView *holder = [[UIView alloc] initWithFrame:content.bounds];
    holder.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    holder.backgroundColor = UIColor.blackColor;
    if (g_iconSnapshot) {
        UIImageView *art = [[UIImageView alloc] initWithImage:g_iconSnapshot];
        art.contentMode = UIViewContentModeScaleAspectFill;
        art.frame = holder.bounds;
        art.autoresizingMask = holder.autoresizingMask;
        [holder addSubview:art];
    }
    holder.userInteractionEnabled = NO;
    [content addSubview:holder];
    g_launchPlaceholder = holder;
}

- (void)showLoadingOverlay {
    if (g_guestScenePresented) return;
    UIView *content = self.guestWindow.rootViewController.view;
    if (!content) return;
    if (!g_loadingOverlay) {
        UIVisualEffectView *backdrop = [[UIVisualEffectView alloc] initWithEffect:
            [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemThickMaterialDark]];
        backdrop.frame = CGRectMake(0, 0, 96, 96);
        backdrop.layer.cornerRadius = 22.0;
        backdrop.layer.cornerCurve = kCACornerCurveContinuous;
        backdrop.clipsToBounds = YES;
        UIActivityIndicatorView *spinner = [[UIActivityIndicatorView alloc]
            initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleLarge];
        spinner.color = UIColor.whiteColor;
        spinner.translatesAutoresizingMaskIntoConstraints = NO;
        [backdrop.contentView addSubview:spinner];
        [NSLayoutConstraint activateConstraints:@[
            [spinner.centerXAnchor constraintEqualToAnchor:backdrop.contentView.centerXAnchor],
            [spinner.centerYAnchor constraintEqualToAnchor:backdrop.contentView.centerYAnchor],
        ]];
        [spinner startAnimating];
        g_loadingOverlay = backdrop;
    }
    if (g_loadingOverlay.superview != content) {
        [g_loadingOverlay removeFromSuperview];
        g_loadingOverlay.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin |
            UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleTopMargin |
            UIViewAutoresizingFlexibleBottomMargin;
        g_loadingOverlay.center = CGPointMake(CGRectGetMidX(content.bounds), CGRectGetMidY(content.bounds));
        [content addSubview:g_loadingOverlay];
    }
    UIView *overlay = g_loadingOverlay;
    overlay.hidden = NO;
    overlay.alpha = 0;
    overlay.transform = CGAffineTransformMakeScale(0.7, 0.7);
    [UIView animateWithDuration:0.45 delay:0 usingSpringWithDamping:0.7 initialSpringVelocity:0.4
                        options:0 animations:^{
        overlay.alpha = 1;
        overlay.transform = CGAffineTransformIdentity;
    } completion:nil];
    KGHostLogf(@"loading overlay shown");
}

// Launch/resume zoom: grow the guest content out of the icon that was tapped,
// the same motion the in-process guest path plays. The window itself is never
// transformed (that corrupts its bounds); only the hosting content view moves.
- (void)playLaunchZoomFromNotedIcon {
    UIView *content = self.guestWindow.rootViewController.view;
    if (!content || !g_zoomSourceValid) return;
    g_zoomSourceValid = NO;
    CGSize screen = [UIScreen mainScreen].bounds.size;
    if (screen.width < 2 || screen.height < 2) return;
    @try {
        CGFloat scaleX = MAX(0.06, g_zoomSourceRect.size.width / screen.width);
        CGFloat scaleY = MAX(0.06, g_zoomSourceRect.size.height / screen.height);
        CGPoint startCenter = CGPointMake(CGRectGetMidX(g_zoomSourceRect), CGRectGetMidY(g_zoomSourceRect));
        CGPoint endCenter = CGPointMake(screen.width / 2.0, screen.height / 2.0);
        content.layer.masksToBounds = YES;
        content.layer.cornerCurve = kCACornerCurveContinuous;
        content.layer.cornerRadius = 22.0;
        content.transform = CGAffineTransformMakeScale(scaleX, scaleY);
        content.center = startCenter;
        [UIView animateWithDuration:0.5 delay:0 usingSpringWithDamping:0.86 initialSpringVelocity:0.35
                            options:UIViewAnimationOptionCurveEaseOut animations:^{
            content.transform = CGAffineTransformIdentity;
            content.center = endCenter;
            content.layer.cornerRadius = 0;
        } completion:^(BOOL finished) {
            content.layer.masksToBounds = NO;
            content.layer.cornerRadius = 0;
            content.transform = CGAffineTransformIdentity;
            content.center = endCenter;
            [self showLoadingOverlay];
        }];
        KGHostLogf(@"launch zoom from %.0f,%.0f scale %.2fx%.2f",
                   startCenter.x, startCenter.y, scaleX, scaleY);
    } @catch (NSException *exception) {
        KGHostLogf(@"launch zoom threw %@: %@", exception.name, exception.reason);
        content.transform = CGAffineTransformIdentity;
        content.center = CGPointMake(screen.width / 2.0, screen.height / 2.0);
        content.layer.masksToBounds = NO;
        content.layer.cornerRadius = 0;
    }
}

- (void)setUpAppPresenter {
    if (self.presenterStarted) return;
    self.presenterStarted = YES;
    // The launch is attached; the slow-start watchdog must not fire later and
    // claim the app "did not start" while it is on screen.
    if (self.launchMonitor) { dispatch_source_cancel(self.launchMonitor); self.launchMonitor = nil; }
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
                KGHostTrace(@"watchdog not-presented");
            } else {
                KGHostLogf(@"watchdog: scene presented (ok)");
                KGHostTrace(@"watchdog presented");
            }
        });
    }
    // Opt-in: record whether the hosted guest has drawn anything, and whether
    // the extension request that carries it is still alive. "presented" alone
    // only means the hosting controller attached its scene view.
    if (KGRGetenv("KAGURA_LAUNCH_TRACE")) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            UIWindow *window = self.guestWindow;
            UIView *surface = self.hostingController.sceneViewController.view;
            BOOL key = window.isKeyWindow;
            BOOL hidden = window.hidden;
            BOOL drawn = surface && !CGRectIsEmpty(surface.bounds) && surface.window != nil;
            KGHostTrace(@"paint guest=%s key=%d hidden=%d surface=%.0fx%.0f drawn=%d pid=%d alive=%d",
                        self.selectedApp.UTF8String ?: "?", (int)key, (int)hidden,
                        surface.bounds.size.width, surface.bounds.size.height, (int)drawn,
                        self.guestPid, (int)self.guestRunning);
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
        NSString *extensionIdentifier = KGHostLiveProcessIdentifier(NULL);
        identity = extensionIdentifier ? [NSClassFromString(@"RBSProcessIdentity") identityForEmbeddedApplicationIdentifier:extensionIdentifier] : nil;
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
    self.hostedScene = scene;
    @try {
        id settings = [scene valueForKey:@"clientSettings"];
        KGHostLogf(@"scene clientSettings=%@ statusBarStyle=%@", settings,
                   [settings valueForKey:@"statusBarStyle"]);
    } @catch (NSException *e) {
        KGHostLogf(@"scene clientSettings unavailable: %@", e.reason);
    }

    CGRect frame = self.guestWindow.bounds;
    [scene configureParameters:^(FBSMutableSceneParameters *parameters) {
        [parameters updateSettingsWithBlock:^(UIMutableApplicationSceneSettings *settings) {
            settings.canShowAlerts = YES;
            settings.foreground = YES;
            settings.level = 1;
            settings.statusBarDisabled = YES;
            settings.persistenceIdentifier = self.selectedContainer ?: @"SileoData";
            // The scene keeps the full screen; the content view's bottom
            // constraint is what stays clear of the always-on bar. Shrinking the
            // scene frame here as well left a black band (double subtraction).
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
            // The guest no longer reaches the bottom edge: drop the home-indicator
            // inset so the toolbar is not counted twice.
            safeInsets.bottom = 0;
            @try {
                settings.safeAreaInsetsPortrait = safeInsets;
            } @catch (__unused NSException *e) {}
            KGHostLogf(@"apex safe area top=%.1f bottom=%.1f", safeInsets.top, safeInsets.bottom);
            [settings setDisplayConfiguration:UIScreen.mainScreen.displayConfiguration];
        }];
        [parameters updateClientSettingsWithBlock:^(UIMutableApplicationSceneClientSettings *clientSettings) {
            clientSettings.interfaceOrientation = UIInterfaceOrientationPortrait;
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
    // The guest stops above the toolbar; the toolbar owns the bottom strip.
    [NSLayoutConstraint activateConstraints:@[
        [contentView.leadingAnchor constraintEqualToAnchor:self.hostContainer.view.leadingAnchor],
        [contentView.trailingAnchor constraintEqualToAnchor:self.hostContainer.view.trailingAnchor],
        [contentView.topAnchor constraintEqualToAnchor:self.hostContainer.view.topAnchor],
        [contentView.bottomAnchor constraintEqualToAnchor:self.hostContainer.view.bottomAnchor
                                                constant:-KGGuestBottomBarInset],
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
    KGGuestLogf("apex presenter after install wantsVisible=%d", (int)self.wantsVisible);
    if (self.wantsVisible) [self showGuestWindow];
    // The guest status bar follows the app's own content, not the window.
    self.statusBar.samplingView = hostingController.sceneViewController.view;
    __weak id weakScene = scene;
    self.statusBar.styleProvider = ^NSInteger {
        @try {
            id liveScene = weakScene;
            id settings = liveScene ? [liveScene valueForKey:@"clientSettings"] : nil;
            id style = settings ? [settings valueForKey:@"statusBarStyle"] : nil;
            return [style integerValue] == 1 ? 1 : 0;
        } @catch (__unused NSException *exception) {
            return 0;
        }
    };
    if (self.wantsVisible) [self.statusBar refresh];
    KGHideLoadingOverlay();
    KGHideLaunchPlaceholder();
    g_guestScenePresented = YES;
    KGHostTrace(@"presented %@", self.selectedApp ?: @"?");
    if (self.launchTiming) KGHostLogf(@"[launch-timing] scene attached=%.3f (not first paint)", NSProcessInfo.processInfo.systemUptime - self.launchStarted);
    if (self.pendingURL) {
        NSURL *url = self.pendingURL;
        self.pendingURL = nil;
        // The remote app has a window at this point but may still be finishing
        // its delegate callbacks; deliver after the current run loop turn.
        dispatch_async(dispatch_get_main_queue(), ^{ [self deliverURL:url]; });
    }
    KGHostLogf(@"guest scene hosted fullscreen");
}

- (void)switchToMostRecentOtherApp {
    KGGuestHost *shared = [KGGuestHost shared];
    NSDictionary *target = nil;
    for (NSDictionary *row in shared.recents) {
        if ([row[@"app"] isEqual:self.selectedApp] &&
            [row[@"container"] isEqual:self.selectedContainer]) continue;
        target = row;
        break;
    }
    if (!target) { KGHostLogf(@"home bar switch: no other recent app"); return; }
    NSString *app = target[@"app"];
    NSString *container = target[@"container"] ?: @"";
    NSString *name = target[@"name"] ?: app ?: @"";
    if (!app.length || !container.length) return;
    NSString *spec = [NSString stringWithFormat:@"%@:%@:%@", app, container, name];
    NSString *error = nil;
    BOOL ok = [shared launchTarget:spec inWindowScene:self.guestWindow.windowScene error:&error];
    KGHostLogf(@"home bar switch -> %@ ok=%d error=%@", spec, ok, error ?: @"-");
}

// The bottom controls live in the host's always-on bar (see
// KGHomeButtonInstallBottomBar); the guest only reserves space for it.
static const CGFloat KGGuestBottomBarInset = 62.0;

- (void)returnHomeFromGuest {
    [self returnHome];
}

// Dismiss any keyboard that outlives the guest: the host's own first responder,
// and the guest process (its scene owns the keyboard while the guest is up).
static void KGDismissGuestKeyboard(void) {
    UIApplication *app = UIApplication.sharedApplication;
    [app sendAction:@selector(resignFirstResponder) to:nil from:nil forEvent:nil];
    for (UIWindow *window in app.windows) [window endEditing:YES];
    notify_post("jp.amania.kagura.guest.dismissKeyboard");
}

// Switching straight from one guest to another must not animate through the
// home screen: that animation outlived the new guest's presentation and then
// raised the home window over it. Do the same work immediately, but still give
// the key window back, so the previous hosted scene leaves the foreground
// instead of staying active while the next guest is presented.
- (void)prepareForDirectSwitch {
    self.wantsVisible = NO;
    KGDismissGuestKeyboard();
    [self captureGuestSnapshot];
    UIView *content = self.guestWindow.rootViewController.view;
    if (content) {
        CGSize screen = [UIScreen mainScreen].bounds.size;
        content.transform = CGAffineTransformIdentity;
        content.center = CGPointMake(screen.width / 2.0, screen.height / 2.0);
        content.layer.masksToBounds = NO;
        content.layer.cornerRadius = 0;
    }
    self.guestWindow.hidden = YES;
    for (UIWindow *window in self.guestWindow.windowScene.windows) {
        if (![window isKindOfClass:UIWindow.class] || window == self.guestWindow || window.hidden) continue;
        [window makeKeyAndVisible];
        break;
    }
    KGGuestEndLaunchZoom();
    KGHideLoadingOverlay();
    KGHideLaunchPlaceholder();
}

- (void)returnHome {
    if (self == [KGGuestHost shared]) { [self.activeSession returnHome]; return; }
    KGHostLogf(@"returnHome app=%@ caller=%@ wantsVisible=%d", self.selectedApp,
               KGCallerTag(__builtin_return_address(0)), (int)self.wantsVisible);
    KGDismissGuestKeyboard();
    KGSBHSetCatalogVisible(1);
    self.wantsVisible = NO;
    [self captureGuestSnapshot];
    if (!self.guestWindow) return;
    KGHideLoadingOverlay();
    KGHideLaunchPlaceholder();
    KGGuestEndLaunchZoom();

    // Zoom the app back into the icon it was launched from, then reveal the home
    // with a small icon bounce — the reverse of the launch zoom.
    UIView *content = self.guestWindow.rootViewController.view;
    if (content && g_returnIconValid) {
        CGSize screen = [UIScreen mainScreen].bounds.size;
        CGFloat scaleX = MAX(0.05, g_returnIconRect.size.width / MAX(1.0, screen.width));
        CGFloat scaleY = MAX(0.05, g_returnIconRect.size.height / MAX(1.0, screen.height));
        CGPoint iconCenter = CGPointMake(CGRectGetMidX(g_returnIconRect), CGRectGetMidY(g_returnIconRect));
        content.layer.masksToBounds = YES;
        content.layer.cornerCurve = kCACornerCurveContinuous;
        KGHostLogf(@"close zoom to %.0f,%.0f scale %.2fx%.2f", iconCenter.x, iconCenter.y, scaleX, scaleY);
        [UIView animateWithDuration:0.32 delay:0 options:UIViewAnimationOptionCurveEaseInOut animations:^{
            content.transform = CGAffineTransformMakeScale(scaleX, scaleY);
            content.center = iconCenter;
            content.layer.cornerRadius = 22.0;
        } completion:^(BOOL finished) {
            [self finishReturnHomeBouncingIcon:YES];
        }];
        return;
    }
    [self finishReturnHomeBouncingIcon:NO];
}

- (void)finishReturnHomeBouncingIcon:(BOOL)bounceIcon {
    if (!self.guestWindow) return;
    UIView *content = self.guestWindow.rootViewController.view;
    if (content) {
        CGSize screen = [UIScreen mainScreen].bounds.size;
        content.transform = CGAffineTransformIdentity;
        content.center = CGPointMake(screen.width / 2.0, screen.height / 2.0);
        content.layer.masksToBounds = NO;
        content.layer.cornerRadius = 0;
    }
    self.guestWindow.hidden = YES;
    // Hand key status back to the home window so the floating home button
    // receives touches again after the guest scene goes away.
    for (UIWindow *window in self.guestWindow.windowScene.windows) {
        if (![window isKindOfClass:UIWindow.class] || window == self.guestWindow || window.hidden) continue;
        [window makeKeyAndVisible];
        [window.rootViewController setNeedsUpdateOfScreenEdgesDeferringSystemGestures];
        break;
    }
    // Another guest may have been presented while this close animation ran; in
    // that case leave the home window alone so it cannot cover the new guest.
    KGGuestHost *active = [KGGuestHost shared].activeSession;
    if (active && active != self && active.wantsVisible) return;
    [[NSNotificationCenter defaultCenter] postNotificationName:@"KGGuestDidHideNotification" object:self];
    if (bounceIcon && g_returnIconValid) {
        CGRect iconRect = g_returnIconRect;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.02 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            extern void KGHomeBounceIconAtRect(CGRect rect);
            KGHomeBounceIconAtRect(iconRect);
        });
    }
    KGHostLogf(@"returned home; guest pid=%d still alive=%d", self.guestPid, self.guestRunning);
}

- (void)startLaunchMonitor:(NSUInteger)generation {
    if (self.launchMonitor) dispatch_source_cancel(self.launchMonitor);
    dispatch_source_t monitor = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    self.launchMonitor = monitor;
    __weak KGGuestHost *weakSelf = self;
    __block NSUInteger checks = 0;
    dispatch_source_set_timer(monitor, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 2), NSEC_PER_SEC / 2, NSEC_PER_SEC / 10);
    dispatch_source_set_event_handler(monitor, ^{
        KGGuestHost *session = weakSelf;
        if (!session || session.generation != generation) return;
        if (!session.guestRunning && session.wantsVisible) { [session handleLaunchFailure:0]; return; }
        if (++checks >= 60) {
            dispatch_source_cancel(session.launchMonitor); session.launchMonitor = nil;
            NSDictionary *state = KGHostLaunchReport(session.launchReportPath, session.launchReportID);
            if (![state[@"stage"] isEqual:@"mainEntered"] || !session.hostingController)
                [session presentLaunchTimeout:generation];
        }
    });
    dispatch_resume(monitor);
}

- (void)presentLaunchTimeout:(NSUInteger)generation {
    if (self.generation != generation || !self.wantsVisible || [KGGuestHost shared].activeSession != self) return;
    // Already attached (or the process is alive with a hosted scene): the slow
    // start is over, whatever the report's last stage says.
    if (self.presenterStarted || self.hostingController) return;
    NSDictionary *state = KGHostLaunchReport(self.launchReportPath, self.launchReportID);
    if ([state[@"stage"] isEqual:@"mainEntered"] && self.hostingController) return;
    UIViewController *presenter = self.guestWindow.hidden ? nil : self.guestWindow.rootViewController;
    if (!presenter) for (UIWindow *window in self.pendingScene.windows)
        if (!window.hidden && window.windowLevel == UIWindowLevelNormal) { presenter = window.rootViewController; break; }
    if (UIApplication.sharedApplication.applicationState != UIApplicationStateActive || !presenter || presenter.presentedViewController) {
        __weak KGGuestHost *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), dispatch_get_main_queue(), ^{ [weakSelf presentLaunchTimeout:generation]; });
        return;
    }
    KGHostDismissGuestLaunchWait();
    KGGuestEndLaunchZoom(); KGHideLoadingOverlay(); KGHideLaunchPlaceholder();
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:KGLocalizedText(@"The app is taking a long time to launch", nil)
        message:KGLocalizedText(@"It has not finished preparing or loading. Signing is not necessarily the cause.", nil)
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Keep waiting", nil) style:UIAlertActionStyleCancel handler:^(UIAlertAction *action) {
        if (self.generation == generation) [self startLaunchMonitor:generation];
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Quit it", nil) style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
        if (self.generation == generation) {
            [self terminateGuest]; KGGuestEndLaunchZoom(); KGHideLoadingOverlay(); KGHideLaunchPlaceholder();
        }
    }]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

- (void)handleLaunchFailure:(NSInteger)code {
    if (self.failureHandled) return;
    if (!self.wantsVisible || [KGGuestHost shared].activeSession != self) { [self terminateGuest]; return; }
    self.failureHandled = YES;
    NSDictionary *state = KGHostLaunchReport(self.launchReportPath, self.launchReportID);
    if (!code && [state[@"request"] isEqual:self.launchReportID] && [state[@"stage"] isEqual:@"failed"])
        code = [state[@"code"] integerValue];
    UIWindowScene *scene = self.pendingScene;
    NSURL *url = self.pendingURL;
    [self terminateGuest];
    KGHostDismissGuestLaunchWait();
    KGGuestEndLaunchZoom(); KGHideLoadingOverlay(); KGHideLaunchPlaceholder();
    [self presentLaunchFailure:code generation:self.generation scene:scene url:url];
}

- (void)presentLaunchFailure:(NSInteger)code generation:(NSUInteger)generation scene:(UIWindowScene *)scene url:(NSURL *)url {
    if (self.generation != generation || !self.wantsVisible || [KGGuestHost shared].activeSession != self) return;
    UIViewController *presenter = nil;
    for (UIWindow *window in scene.windows) {
        if (!window.hidden && window.rootViewController && window.windowLevel == UIWindowLevelNormal) {
            presenter = window.rootViewController; break;
        }
    }
    // Use native alerts: Dynamic Type, VoiceOver labels and system touch targets.
    if (UIApplication.sharedApplication.applicationState != UIApplicationStateActive || !presenter || presenter.presentedViewController) {
        __weak KGGuestHost *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 2), dispatch_get_main_queue(), ^{
            [weakSelf presentLaunchFailure:code generation:generation scene:scene url:url];
        });
        return;
    }
    NSString *message = code == 1 ? KGLocalizedText(@"The app needs to be prepared or its signature refreshed. Check that the signing settings hold a valid certificate.", nil) :
        KGLocalizedText(@"Repairing and re-signing may help. A launch can also fail for reasons other than signing.", nil);
    if (self.repairRetry) message = KGLocalizedText(@"The app still does not launch after repair. Reinstall the IPA or check that the app is compatible.", nil);
    NSString *stage = @{@1:KGLocalizedText(@"preparing and signing", nil), @2:KGLocalizedText(@"copying the app", nil),
                        @3:KGLocalizedText(@"loading the executable", nil), @4:KGLocalizedText(@"loading the bundle", nil),
                        @5:KGLocalizedText(@"entry point", nil), @6:KGLocalizedText(@"guest initialization or main returned", nil),
                        @7:KGLocalizedText(@"guest exception", nil)}[@(code)] ?:
        KGLocalizedText(@"an unknown exit or a failed launch request", nil);
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:KGLocalizedText(@"Could not launch the app", nil)
        message:[message stringByAppendingFormat:@"\n\n%@", KGLocalizedText(@"Stage: %@", stage)]
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Close", nil) style:UIAlertActionStyleCancel handler:nil]];
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:[@"Documents/Applications/" stringByAppendingString:self.selectedApp]];
    BOOL ipa = [NSFileManager.defaultManager fileExistsAtPath:[path stringByAppendingPathComponent:@"LCAppInfo.plist"]];
    if (!self.repairRetry && ipa) {
        [alert addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Repair and re-sign", nil) style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            if (self.generation != generation || self.repairing) return;
            self.repairing = YES;
            [presenter dismissViewControllerAnimated:YES completion:^{
                // Other containers must not keep the executable mapped during replacement.
                for (KGGuestHost *session in [[KGGuestHost shared].guestSessions.allValues copy])
                    if (session != self && [session.selectedApp isEqual:self.selectedApp]) [session terminateGuest];
                UIAlertController *progress = [UIAlertController alertControllerWithTitle:KGLocalizedText(@"Repairing and re-signing", nil)
                    message:KGLocalizedText(@"The app's data is kept. Please wait for it to finish.", nil)
                    preferredStyle:UIAlertControllerStyleAlert];
                [presenter presentViewController:progress animated:YES completion:^{
                    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                        NSError *error = nil;
                        BOOL ok = [KGIPAInstaller repairInstalledAppAtPath:path error:&error];
                        dispatch_async(dispatch_get_main_queue(), ^{
                            self.repairing = NO;
                            [progress dismissViewControllerAnimated:YES completion:^{
                                [self finishRepair:ok generation:generation scene:scene url:url presenter:presenter];
                            }];
                        });
                    });
                }];
            }];
        }]];
    }
    [presenter presentViewController:alert animated:YES completion:nil];
}

- (void)finishRepair:(BOOL)ok generation:(NSUInteger)generation scene:(UIWindowScene *)scene
                 url:(NSURL *)url presenter:(UIViewController *)presenter {
    if (self.generation != generation || !self.wantsVisible || [KGGuestHost shared].activeSession != self) return;
    if (UIApplication.sharedApplication.applicationState != UIApplicationStateActive || presenter.presentedViewController) {
        __weak KGGuestHost *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 2), dispatch_get_main_queue(), ^{
            [weakSelf finishRepair:ok generation:generation scene:scene url:url presenter:presenter];
        });
        return;
    }
    if (!ok) {
        UIAlertController *failed = [UIAlertController alertControllerWithTitle:KGLocalizedText(@"Repair failed", nil)
            message:KGLocalizedText(@"The original app and its data are kept. Check the certificate in Bootloader → Signing. A damaged IPA has to be reinstalled.", nil)
            preferredStyle:UIAlertControllerStyleAlert];
        [failed addAction:[UIAlertAction actionWithTitle:KGLocalizedText(@"Close", nil) style:UIAlertActionStyleCancel handler:nil]];
        [presenter presentViewController:failed animated:YES completion:nil];
        return;
    }
    self.repairRetry = YES;
    self.failureHandled = NO;
    NSString *reason = nil;
    self.pendingURL = url;
    if (![self launchApp:self.selectedApp container:self.selectedContainer name:self.selectedApp.stringByDeletingPathExtension scene:scene error:&reason])
        [self handleLaunchFailure:0];
    else if (url) self.pendingURL = url;
}

- (void)tearDownGuestWindow {
    if (!NSThread.isMainThread) {
        // FrontBoard scene teardown must run on the main thread. Calling
        // _UISceneHostingController invalidate off-main raised SIGTRAP inside
        // FrontBoard and killed the host.
        dispatch_async(dispatch_get_main_queue(), ^{ [self tearDownGuestWindow]; });
        return;
    }
    [KGIPAInstaller requestInPlaceSigningWithLog:^(NSString *message) { KGHostLogf(@"[inplace] %@", message); }];
    self.launching = NO;
    self.presenterStarted = NO;
    self.stageReadyReceived = NO;
    if (self.launchMonitor) { dispatch_source_cancel(self.launchMonitor); self.launchMonitor = nil; }
    if (self.hasLaunchReportObserver) { notify_cancel(self.launchReportToken); self.hasLaunchReportObserver = NO; }
    if (self.launchReportPath) [NSFileManager.defaultManager removeItemAtPath:self.launchReportPath error:nil];
    self.launchReportPath = nil;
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
    self.pendingURL = nil;
}

- (void)terminateGuest {
    if (self == [KGGuestHost shared]) { [self.activeSession terminateGuest]; return; }
    ++self.generation;
    // An extension object can represent multiple requests. Terminate only this
    // session's process; a pending request is handled by its completion block.
    if (self.guestPid > 0 && self.guestRunning) kill(self.guestPid, SIGKILL);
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
