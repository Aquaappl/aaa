// Escapist — what only apps need.
//
// - App groups: containerURLForSecurityApplicationGroupIdentifier: answers a folder in
//   Escapist's rootfs (shared by the guest apps of that group).
// - URLs: opening a URL another guest app handles goes to the kernel, which starts or brings
//   forward that app; other URLs go to iOS as usual.
// - Accessibility bundles: a guest that carries an Apple system identifier (Escapist's own
//   SpringBoard is com.apple.springboard, so tweaks filtered on it load) would get the
//   accessibility bundles iOS keeps for the real system process. They link private frameworks
//   that check the real process and abort (SpringBoardUI: "This process should not be linking
//   or loading SpringBoardUI.framework", build 0b1252d41dd6), so they are not loaded there.
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include "EKGuest.h"
#include <notify.h>

@implementation NSFileManager (EKAppGroups)
- (NSURL *)ek_containerURLForSecurityApplicationGroupIdentifier:(NSString *)group
{
    if (group.length == 0 || ek_proc.rootfsLen == 0) return [self ek_containerURLForSecurityApplicationGroupIdentifier:group];
    NSString *path = [NSString stringWithFormat:@"%s/var/mobile/Containers/Shared/AppGroup/%@", ek_proc.rootfs, group];
    [self createDirectoryAtPath:[path stringByAppendingPathComponent:@"Library/Caches"] withIntermediateDirectories:YES attributes:nil error:nil];
    return [NSURL fileURLWithPath:path isDirectory:YES];
}
@end

static BOOL ek_open_in_guest(NSURL *url)
{
    if (url == nil || url.isFileURL) return NO;
    NSString *scheme = url.scheme.lowercaseString;
    if (scheme.length == 0 || [scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"]) return NO;
    CFMutableDictionaryRef d = ek_dict_new();
    ek_dict_set_string(d, "url", url.absoluteString.UTF8String);
    int err = ek_call0(EK_OP_OPEN_APP, d, NULL);
    CFRelease(d);
    return err == 0;
}

@implementation UIApplication (EKURLs)
- (void)ek_openURL:(NSURL *)url options:(NSDictionary *)options completionHandler:(void (^)(BOOL))completion
{
    if (ek_open_in_guest(url)) {
        if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(YES); });
        return;
    }
    [self ek_openURL:url options:options completionHandler:completion];
}
@end

static BOOL ek_skip_bundle(NSBundle *b)
{
    if (strncmp(ek_proc.bundleID, "com.apple.", 10) != 0) return NO;
    if (![b.bundlePath containsString:@"/System/Library/AccessibilityBundles/"]) return NO;
    static NSMutableSet *logged;
    @synchronized (NSBundle.class) {
        if (logged == nil) logged = [NSMutableSet set];
        if (![logged containsObject:b.bundlePath]) {
            [logged addObject:b.bundlePath];
            ek_log("accessibility: not loading %s (it is made for the real %s)", b.bundlePath.UTF8String, ek_proc.bundleID);
        }
    }
    return YES;
}

@implementation NSBundle (EKAccessibility)
- (BOOL)ek_loadAndReturnError:(NSError **)error
{
    if (ek_skip_bundle(self)) {
        if (error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoPermissionError userInfo:nil];
        return NO;
    }
    return [self ek_loadAndReturnError:error];
}
- (BOOL)ek_load
{
    if (ek_skip_bundle(self)) return NO;
    return [self ek_load];
}
@end

// ---- apps written before scenes (no scene delegate) ----
// Same fixes as LiveContainer's TweakLoader (UIKit+GuestHooks.m), for the same reason: the app runs
// inside an app extension.
// - UIKit treats an app in an extension as an extension and calls the delegate before the scene
//   connects, so UIApplication.windows is still empty in application:didFinishLaunching... Sileo
//   checks windows.first there ("Fatal error: Invalid Storyboard") and Zebra reads windows[0]
//   (NSRangeException), build c5958ae9d13c. Answering YES here makes UIKit behave as an app.
// - Windows of such apps are not given a scene, so they are attached to the connected one when
//   they are shown, and the status bar frame comes from that scene.

@implementation UIApplication (EKLegacyApps)
+ (BOOL)ek_wantsApplicationBehaviorAsExtension { return YES; }

- (CGRect)ek_statusBarFrame
{
    UIWindowScene *scene = (UIWindowScene *)self.connectedScenes.anyObject;
    if ([scene isKindOfClass:UIWindowScene.class] && scene.statusBarManager) return scene.statusBarManager.statusBarFrame;
    return [self ek_statusBarFrame];
}

- (void)ek_setDelegate:(id<UIApplicationDelegate>)delegate
{
    static dispatch_once_t once;
    if (delegate && ![delegate respondsToSelector:@selector(application:configurationForConnectingSceneSession:options:)]) {
        dispatch_once(&once, ^{
            void ek_swap(Class c, SEL a, SEL b);
            ek_swap(UIWindow.class, @selector(makeKeyAndVisible), @selector(ek_makeKeyAndVisible));
            ek_swap(UIWindow.class, @selector(makeKeyWindow), @selector(ek_makeKeyWindow));
            ek_swap(UIWindow.class, @selector(setHidden:), @selector(ek_setHidden:));
            ek_swap(UIApplication.class, @selector(statusBarFrame), @selector(ek_statusBarFrame));
            ek_log("app: no scene delegate; windows are attached to the app's scene when shown");
        });
    }
    [self ek_setDelegate:delegate];
}
@end

@implementation UIWindow (EKLegacyApps)
- (void)ek_attachToScene
{
    if (self.windowScene) return;
    // sharedApplication is marked unavailable for extensions; this runs inside the app's UIKit
    UIApplication *app = ((id (*)(id, SEL))objc_msgSend)(UIApplication.class, @selector(sharedApplication));
    for (UIScene *scene in app.connectedScenes) {
        if ([scene isKindOfClass:UIWindowScene.class] && ((UIWindowScene *)scene).screen == self.screen) {
            self.windowScene = (UIWindowScene *)scene;
            return;
        }
    }
}
- (void)ek_makeKeyAndVisible { [self ek_attachToScene]; [self ek_makeKeyAndVisible]; }
- (void)ek_makeKeyWindow { [self ek_attachToScene]; [self ek_makeKeyWindow]; }
- (void)ek_setHidden:(BOOL)hidden { [self ek_attachToScene]; [self ek_setHidden:hidden]; }
@end

void ek_swap(Class c, SEL a, SEL b);
void ek_swap(Class c, SEL a, SEL b)
{
    Method m1 = class_getInstanceMethod(c, a), m2 = class_getInstanceMethod(c, b);
    if (m1 && m2) method_exchangeImplementations(m1, m2);
}


// ---- URLs the app is opened with (EK_OP_OPEN_APP with a URL: a widget's link, another app) ----
// The kernel cannot hand the app a URL through FrontBoard, so it leaves it in the app's data
// container; once the app (or its scene) is active, it is given to the app the way iOS would
// (scene:openURLContexts: / application:openURL:options:). From SwitzachWidgetProbe's WidgetLinks.

static NSString *ek_open_url_path(void)
{
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Caches/" EK_OPEN_URL_FILE];
}

static BOOL ek_deliver_to_scenes(NSURL *url)
{
    Class contextClass = NSClassFromString(@"UIOpenURLContext"), optionsClass = NSClassFromString(@"UISceneOpenURLOptions");
    if (!contextClass) return NO;
    UIApplication *app = ((UIApplication *(*)(id, SEL))objc_msgSend)(UIApplication.class, @selector(sharedApplication));
    for (UIScene *scene in app.connectedScenes) {
        id delegate = scene.delegate;
        if (![delegate respondsToSelector:@selector(scene:openURLContexts:)]) continue;
        if (scene.activationState != UISceneActivationStateForegroundActive && app.connectedScenes.count > 1) continue;
        @try {
            // UIOpenURLContext has no public initializer: its read-only properties are filled in
            id context = [[contextClass alloc] init];
            [context setValue:url forKey:@"URL"];
            id options = optionsClass ? [[optionsClass alloc] init] : nil;
            if (options) [context setValue:options forKey:@"options"];
            [delegate scene:scene openURLContexts:[NSSet setWithObject:context]];
            ek_log("open url: scene:openURLContexts: %s", url.absoluteString.UTF8String);
            return YES;
        } @catch (NSException *e) {
            ek_log("open url: scene delivery failed: %s", e.reason.UTF8String);
        }
    }
    return NO;
}

static BOOL ek_deliver_to_app_delegate(NSURL *url)
{
    UIApplication *app = ((UIApplication *(*)(id, SEL))objc_msgSend)(UIApplication.class, @selector(sharedApplication));
    id<UIApplicationDelegate> delegate = app.delegate;
    if (![delegate respondsToSelector:@selector(application:openURL:options:)]) return NO;
    @try {
        [delegate application:app openURL:url options:@{}];
        ek_log("open url: application:openURL:options: %s", url.absoluteString.UTF8String);
        return YES;
    } @catch (NSException *e) {
        ek_log("open url: app delegate delivery failed: %s", e.reason.UTF8String);
        return NO;
    }
}

// Keep dynamic shortcuts in the guest's own cache, never on the host's icon.
@implementation UIApplication (EKGuestShortcuts)
- (void)ek_setShortcutItems:(NSArray<UIApplicationShortcutItem *> *)items
{
    NSMutableArray *entries = [NSMutableArray array];
    for (UIApplicationShortcutItem *item in items) {
        if (!item.type.length || !item.localizedTitle.length) continue;
        NSMutableDictionary *entry = [@{@"UIApplicationShortcutItemType": item.type,
                                         @"UIApplicationShortcutItemTitle": item.localizedTitle} mutableCopy];
        if (item.localizedSubtitle) entry[@"UIApplicationShortcutItemSubtitle"] = item.localizedSubtitle;
        if (item.userInfo && [NSPropertyListSerialization propertyList:item.userInfo isValidForFormat:NSPropertyListBinaryFormat_v1_0])
            entry[@"UIApplicationShortcutItemUserInfo"] = item.userInfo;
        [entries addObject:entry];
        if (entries.count == 4) break;
    }
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Caches/" EK_SHORTCUT_FILE];
    [entries writeToFile:path atomically:YES];
    objc_setAssociatedObject(self, @selector(ek_shortcutItems), items, OBJC_ASSOCIATION_COPY_NONATOMIC);
}
- (NSArray *)ek_shortcutItems
{
    return objc_getAssociatedObject(self, @selector(ek_shortcutItems));
}
@end

static BOOL ek_deliver_shortcut(NSDictionary *action)
{
    if (![action[@"type"] isKindOfClass:NSString.class] || ![action[@"title"] isKindOfClass:NSString.class]) return YES;
    UIApplication *app = ((UIApplication *(*)(id,SEL))objc_msgSend)(UIApplication.class, @selector(sharedApplication));
    UIApplicationShortcutItem *item = [[UIApplicationShortcutItem alloc] initWithType:action[@"type"]
        localizedTitle:action[@"title"] localizedSubtitle:([action[@"subtitle"] isKindOfClass:NSString.class] ? action[@"subtitle"] : nil)
        icon:nil userInfo:([action[@"user"] isKindOfClass:NSDictionary.class] ? action[@"user"] : nil)];
    void (^completion)(BOOL) = ^(BOOL ok) { ek_log("quick action: %s handled=%d", item.type.UTF8String, ok); };
    for (UIWindowScene *scene in app.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class] || scene.activationState != UISceneActivationStateForegroundActive) continue;
        id<UIWindowSceneDelegate> delegate = (id)scene.delegate;
        if ([delegate respondsToSelector:@selector(windowScene:performActionForShortcutItem:completionHandler:)]) {
            [delegate windowScene:scene performActionForShortcutItem:item completionHandler:completion];
            return YES;
        }
    }
    if ([app.delegate respondsToSelector:@selector(application:performActionForShortcutItem:completionHandler:)]) {
        [app.delegate application:app performActionForShortcutItem:item completionHandler:completion];
        return YES;
    }
    return NO;
}

static void ek_deliver_pending_url(void)
{
    NSString *path = ek_open_url_path();
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:path];
    if (!d) return;
    NSString *s = [d[@"url"] isKindOfClass:NSString.class] ? d[@"url"] : nil;
    NSURL *url = s ? [NSURL URLWithString:s] : nil;
    BOOL fresh = CFAbsoluteTimeGetCurrent() - [d[@"time"] doubleValue] < 45;
    if (fresh && [d[@"shortcut"] isKindOfClass:NSDictionary.class] && [d[@"app"] isEqual:@(ek_proc.bundleID)]) {
        if (ek_deliver_shortcut(d[@"shortcut"])) [NSFileManager.defaultManager removeItemAtPath:path error:nil];
        return;
    }
    if (!url || !fresh || ek_deliver_to_scenes(url) || ek_deliver_to_app_delegate(url))
        [NSFileManager.defaultManager removeItemAtPath:path error:nil];
}

static void ek_schedule_url_delivery(void)
{
    // a moment later: a freshly launched app sets up its windows and routing first
    for (NSNumber *delay in @[ @0.4, @1.5 ]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            ek_deliver_pending_url();
        });
    }
}

static NSArray<UIWindow *> *ek_app_windows(void);

// Process check-in precedes UIApplicationMain. Wait for a visible app window,
// including legacy apps that attach it after activation.
static void ek_first_window(void)
{
    static BOOL sent, queued;
    static NSUInteger retries;
    if (sent || queued) return;
    queued = YES;
    dispatch_async(dispatch_get_main_queue(), ^{
        queued = NO;
        for (UIWindow *window in ek_app_windows()) {
            if (window.hidden || window.alpha <= 0 || window.windowLevel != UIWindowLevelNormal ||
                CGRectIsEmpty(window.bounds) || (!window.rootViewController && !window.subviews.count)) continue;
            if (window.windowScene && window.windowScene.activationState != UISceneActivationStateForegroundActive) continue;
            sent = YES;
            [CATransaction begin];
            [CATransaction setCompletionBlock:^{
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    CFMutableDictionaryRef d = ek_dict_new();
                    ek_dict_set_string(d, "action", "first-window");
                    ek_call0(EK_OP_SHELL, d, NULL);
                    CFRelease(d);
                });
            }];
            [window setNeedsLayout];
            [CATransaction commit];
            return;
        }
        if (retries++ < 40) {
            queued = YES;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100*NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
                queued = NO;
                ek_first_window();
            });
        }
    });
}

static void ek_open_url_install(void)
{
    NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
    [nc addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n) { ek_schedule_url_delivery(); }];
    [nc addObserverForName:UISceneDidActivateNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n) { ek_schedule_url_delivery(); }];
    // An app that is already running (and stays active while it comes to the front) is told.
    int token;
    NSString *name = [@EK_NOTE_OPEN_URL stringByAppendingString:@(ek_proc.bundleID)];
    notify_register_dispatch(name.UTF8String, &token, dispatch_get_main_queue(), ^(int t) { ek_schedule_url_delivery(); });
}


// ---- ◀ on Escapist's navigation bar: back one screen, as Android's back does ----
// The sheet or alert on top is dismissed, else the deepest navigation controller on screen goes
// back a screen. When there is nothing to go back from, the app goes to the background (home).

static UIViewController *ek_deepest_poppable(UIViewController *vc)
{
    if (vc == nil || vc.view.window == nil) return nil;
    UIViewController *found = nil;
    if ([vc isKindOfClass:UITabBarController.class]) {
        found = ek_deepest_poppable(((UITabBarController *)vc).selectedViewController);
    } else if ([vc isKindOfClass:UINavigationController.class]) {
        UINavigationController *nav = (UINavigationController *)vc;
        found = ek_deepest_poppable(nav.topViewController);
        if (found == nil && nav.viewControllers.count > 1) found = nav;
        return found;
    } else if ([vc isKindOfClass:UISplitViewController.class]) {
        for (UIViewController *c in [((UISplitViewController *)vc).viewControllers reverseObjectEnumerator]) {
            if ((found = ek_deepest_poppable(c))) break;
        }
        return found;
    }
    if (found) return found;
    for (UIViewController *c in [vc.childViewControllers reverseObjectEnumerator]) {
        if ((found = ek_deepest_poppable(c))) break;
    }
    return found;
}

static NSArray<UIWindow *> *ek_app_windows(void)
{
    UIApplication *app = ((UIApplication *(*)(id, SEL))objc_msgSend)(UIApplication.class, @selector(sharedApplication));
    NSMutableArray *windows = [NSMutableArray array];
    for (UIScene *scene in app.connectedScenes) {
        if ([scene isKindOfClass:UIWindowScene.class]) [windows addObjectsFromArray:((UIWindowScene *)scene).windows];
    }
    if (windows.count == 0) {
        NSArray *legacy = [app valueForKey:@"windows"];
        if ([legacy isKindOfClass:NSArray.class]) [windows addObjectsFromArray:legacy];
    }
    // the key window first, then the others from the top
    [windows sortUsingComparator:^NSComparisonResult(UIWindow *a, UIWindow *b) {
        if (a.isKeyWindow != b.isKeyWindow) return a.isKeyWindow ? NSOrderedAscending : NSOrderedDescending;
        return a.windowLevel > b.windowLevel ? NSOrderedAscending : a.windowLevel < b.windowLevel ? NSOrderedDescending : NSOrderedSame;
    }];
    return windows;
}

static BOOL ek_go_back(void)
{
    for (UIWindow *w in ek_app_windows()) {
        if (w.hidden || w.alpha < 0.01 || w.rootViewController == nil) continue;
        UIViewController *root = w.rootViewController, *top = root;
        while (top.presentedViewController && !top.presentedViewController.isBeingDismissed) top = top.presentedViewController;
        if (top != root) {
            UIViewController *nav = ek_deepest_poppable(top);
            if (nav) {
                [(UINavigationController *)nav popViewControllerAnimated:YES];
                ek_log("back: popped a screen in %s", object_getClassName(top));
            } else {
                [top.presentingViewController dismissViewControllerAnimated:YES completion:nil];
                ek_log("back: dismissed %s", object_getClassName(top));
            }
            return YES;
        }
        UIViewController *nav = ek_deepest_poppable(root);
        if (nav) {
            [(UINavigationController *)nav popViewControllerAnimated:YES];
            ek_log("back: popped a screen in %s", object_getClassName(nav));
            return YES;
        }
    }
    return NO;
}

static void ek_back_install(void)
{
    int token;
    NSString *bid = @(ek_proc.bundleID);
    NSString *name = [@EK_NOTE_BACK stringByAppendingString:bid], *handled = [@EK_NOTE_BACK_HANDLED stringByAppendingString:bid];
    notify_register_dispatch(name.UTF8String, &token, dispatch_get_main_queue(), ^(int t) {
        BOOL done = NO;
        @try {
            done = ek_go_back();
        } @catch (NSException *e) {
            ek_log("back: %s", e.reason.UTF8String);
        }
        // nothing to go back from: Escapist goes home (it waits for this answer)
        if (done) notify_post(handled.UTF8String);
    });
}

void ek_app_install(void)
{
    ek_swap(NSFileManager.class, @selector(containerURLForSecurityApplicationGroupIdentifier:), @selector(ek_containerURLForSecurityApplicationGroupIdentifier:));
    ek_swap(UIApplication.class, @selector(openURL:options:completionHandler:), @selector(ek_openURL:options:completionHandler:));
    ek_swap(UIApplication.class, @selector(setDelegate:), @selector(ek_setDelegate:));
    {
        // a class method; UIKit may not have it at all, in which case it is added
        Class meta = object_getClass(UIApplication.class);
        SEL sel = NSSelectorFromString(@"_wantsApplicationBehaviorAsExtension");
        Method mine = class_getClassMethod(UIApplication.class, @selector(ek_wantsApplicationBehaviorAsExtension));
        class_replaceMethod(meta, sel, method_getImplementation(mine), method_getTypeEncoding(mine));
    }
    if (strncmp(ek_proc.bundleID, "com.apple.", 10) == 0) {
        ek_swap(NSBundle.class, @selector(loadAndReturnError:), @selector(ek_loadAndReturnError:));
        ek_swap(NSBundle.class, @selector(load), @selector(ek_load));
    }
    ek_now_playing_install();
    if (strcmp(ek_proc.bundleID, EK_SPRINGBOARD_ID) != 0) {
        if (class_getInstanceMethod(UIApplication.class, @selector(shortcutItems)))
            ek_swap(UIApplication.class, @selector(shortcutItems), @selector(ek_shortcutItems));
        if (class_getInstanceMethod(UIApplication.class, @selector(setShortcutItems:)))
            ek_swap(UIApplication.class, @selector(setShortcutItems:), @selector(ek_setShortcutItems:));
        for (NSString *name in @[UIApplicationDidBecomeActiveNotification, UISceneDidActivateNotification,
                                 UIWindowDidBecomeVisibleNotification, UIWindowDidBecomeKeyNotification])
            [NSNotificationCenter.defaultCenter addObserverForName:name object:nil queue:NSOperationQueue.mainQueue
                usingBlock:^(NSNotification *note) { ek_first_window(); }];
        ek_open_url_install();
        ek_schedule_url_delivery();
        ek_back_install();
        ek_badge_install();
    }
    // also in Escapist's SpringBoard: SpringBoard tweaks respring this way (LumenBoard's Apply)
    ek_respring_install();
}

// ---- a door to the kernel for Escapist's own guest programs (the SpringBoard) ----
// They are ordinary guest apps: they find this class by name and call the kernel through it.

@interface EKGuestKernel : NSObject
@end

@implementation EKGuestKernel
+ (NSDictionary *)call:(uint32_t)op request:(NSDictionary *)request error:(int *)error
{
    CFMutableDictionaryRef d = request ? CFDictionaryCreateMutableCopy(NULL, 0, (__bridge CFDictionaryRef)request) : ek_dict_new();
    CFDictionaryRef r = NULL;
    int err = ek_call0(op, d, &r);
    CFRelease(d);
    if (error) *error = err;
    return r ? (__bridge_transfer NSDictionary *)r : @{};
}
+ (int)pid { return ek_id.pid; }
+ (NSString *)jbroot { return ek_proc.jbrootLen ? @(ek_proc.jbroot) : nil; }
+ (NSString *)rootfs { return ek_proc.rootfsLen ? @(ek_proc.rootfs) : nil; }
@end
