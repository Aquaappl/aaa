//
//  LCGuestUI.m
//  SBHost
//
//  SBHost Phase 3: run a guest app's UI *inside the host process*.
//
//  LCBootstrap already knows how to load a guest bundle (dlopen + main-bundle swap + SDK spoof).
//  Instead of jumping into the guest's UIApplicationMain (which would replace the whole app UI and
//  never return), this file:
//
//    1. finds the guest's UIApplicationDelegate class in the freshly loaded guest image,
//    2. builds the guest's window from the guest's main storyboard (Sileo requires the storyboard
//       to have created the tab bar controller before its delegate runs),
//    3. attaches that window to the host's window scene and drives the delegate's launch callbacks,
//    4. installs a home-bar overlay window above the guest so the user can return to the host's
//       SpringBoard replica without terminating the guest (the guest keeps running in-process, so
//       its state survives and tapping the icon again just brings the window back).
//
//  This is the in-process counterpart of the (frontboard-hosted) LiveProcess.appex path in
//  GuestHost.m.
//

#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import "Tweaks.h"

#define GUI_LOG(...) SBHGuestLogf(__VA_ARGS__)

// ---------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------
static UIWindow *g_guestWindow = nil;
static id g_guestDelegate = nil;
static UIWindow *g_overlayWindow = nil;
static UIWindow *g_homeWindow = nil;      // host home window, restored by the overlay
static UIWindowScene *g_hostScene = nil;
static BOOL g_guestVisible = NO;

// ---------------------------------------------------------------------------------------------
// Home-bar overlay
//
// The overlay window sits above the guest so its bar is always reachable, but every touch outside
// the bar must fall through to the guest window below.
// ---------------------------------------------------------------------------------------------
@interface SBHHomeBarRootView : UIView
@end
@implementation SBHHomeBarRootView
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    return (hit == self) ? nil : hit;   // nothing of ours here -> let the guest window handle it
}
@end

static void SBHGuestUIReturnHome(void);   // fwd
static void SBHScheduleAutoSequence(void); // fwd
static void SBHInstallWindowsOrderHook(void); // fwd

@interface SBHHomeBarTarget : NSObject
@end
@implementation SBHHomeBarTarget
+ (void)tap:(id)sender { (void)sender; SBHGuestUIReturnHome(); }
@end

static void SBHInstallOverlay(UIWindowScene *scene) {
    if (g_overlayWindow) return;
    UIWindow *w = [[UIWindow alloc] init];
    if (scene) w.windowScene = scene;
    w.windowLevel = UIWindowLevelAlert + 10;
    w.backgroundColor = [UIColor clearColor];
    UIViewController *vc = [UIViewController new];
    SBHHomeBarRootView *root = [[SBHHomeBarRootView alloc] initWithFrame:[UIScreen mainScreen].bounds];
    root.backgroundColor = [UIColor clearColor];
    root.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    vc.view = root;
    w.rootViewController = vc;

    // Touch target is deliberately larger than the drawn bar (44pt tall), lifted off the bottom
    // edge so it does not fight the system home indicator.
    UIView *hit = [[UIView alloc] initWithFrame:CGRectMake(0, root.bounds.size.height - 68, root.bounds.size.width, 44)];
    hit.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleWidth;
    hit.backgroundColor = [UIColor clearColor];
    [hit addGestureRecognizer:[[UITapGestureRecognizer alloc] initWithTarget:[SBHHomeBarTarget class] action:@selector(tap:)]];
    [root addSubview:hit];

    UIView *bar = [[UIView alloc] initWithFrame:CGRectMake((root.bounds.size.width - 140) / 2.0,
                                                          root.bounds.size.height - 32, 140, 6)];
    bar.autoresizingMask = UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin;
    bar.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.45];
    bar.layer.cornerRadius = 3.0;
    bar.userInteractionEnabled = NO;
    [root addSubview:bar];

    g_overlayWindow = w;
    GUI_LOG("overlay: installed window=%p level=%g", w, (double)w.windowLevel);
}

// ---------------------------------------------------------------------------------------------
// Show / hide
// ---------------------------------------------------------------------------------------------
void SBHGuestUISetHomeWindow(UIWindow *window) {
    g_homeWindow = window;
}

BOOL SBHGuestUIIsRunning(void) {
    return g_guestWindow != nil;
}

void SBHGuestUIShow(UIWindowScene *scene) {
    if (!g_guestWindow) return;
    if (scene && !g_guestWindow.windowScene) g_guestWindow.windowScene = scene;
    g_guestWindow.hidden = NO;
    [g_guestWindow makeKeyAndVisible];
    if (g_overlayWindow) {
        if (scene && !g_overlayWindow.windowScene) g_overlayWindow.windowScene = scene;
        g_overlayWindow.hidden = NO;
    }
    g_guestVisible = YES;
    GUI_LOG("show: guest window=%p visible (level=%g)", g_guestWindow, (double)g_guestWindow.windowLevel);
}

static void SBHGuestUIReturnHome(void) {
    if (!g_guestWindow) return;
    g_guestWindow.hidden = YES;
    g_guestVisible = NO;
    if (g_overlayWindow) g_overlayWindow.hidden = YES;
    if (g_homeWindow) {
        [g_homeWindow makeKeyAndVisible];
        GUI_LOG("home: guest hidden, home window=%p key again (guest still alive)", g_homeWindow);
    } else {
        GUI_LOG("home: guest hidden but no home window captured");
    }
}

// ---------------------------------------------------------------------------------------------
// Guest delegate discovery
// ---------------------------------------------------------------------------------------------
static Class SBHFindGuestDelegateClass(NSBundle *appBundle) {
    // 1) Sileo is a Swift app: NSClassFromString resolves "Module.Class".
    NSString *module = appBundle.infoDictionary[@"CFBundleName"];
    NSMutableArray *names = [NSMutableArray arrayWithObjects:@"SileoAppDelegate", @"AppDelegate", nil];
    if (module.length) [names insertObject:[NSString stringWithFormat:@"%@.AppDelegate", module] atIndex:0];
    if (module.length) [names insertObject:[NSString stringWithFormat:@"%@.%@", module, @"SileoAppDelegate"] atIndex:1];
    for (NSString *name in names) {
        Class c = NSClassFromString(name);
        if (c && class_conformsToProtocol(c, @protocol(UIApplicationDelegate)) && [c isSubclassOfClass:[UIResponder class]]) {
            GUI_LOG("delegate: found %s by name", class_getName(c));
            return c;
        }
    }

    // 2) Scan every class whose image is the guest executable.
    NSString *exe = appBundle.executablePath;
    const char *exePath = exe.UTF8String;
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    Class found = nil;
    for (unsigned int i = 0; i < count && !found; i++) {
        Class c = classes[i];
        const char *img = class_getImageName(c);
        if (!img || !exePath || !strstr(img, exePath)) continue;
        if (!class_conformsToProtocol(c, @protocol(UIApplicationDelegate))) continue;
        if (![c isSubclassOfClass:[UIResponder class]]) continue;
        found = c;
    }
    if (classes) free(classes);
    if (found) GUI_LOG("delegate: found %s by image scan", class_getName(found));
    return found;
}

// ---------------------------------------------------------------------------------------------
// Guest safety hooks
//
// Sileo (or a dependency) calls -valueForKey: with a key the receiver does not implement, which
// raises NSUnknownKeyException and aborts the whole host process. Log the offending class/key and
// return nil instead (same result as a nil property). Every NSException is also logged before it
// aborts so the reason is visible in sbhost.log.
// ---------------------------------------------------------------------------------------------
static IMP o_vfuk;
static id h_vfuk(id self, SEL _cmd, NSString *key) {
    GUI_LOG("kvc-guard: %s -valueForUndefinedKey:%s -> nil", class_getName([self class]), key.UTF8String ?: "-");
    return nil;
}
static IMP o_exc_raise;
static void h_exc_raise(NSException *self, SEL _cmd) {
    GUI_LOG("exception: %s : %s", self.name.UTF8String ?: "-", self.reason.UTF8String ?: "-");
    GUI_LOG("exception stack: %s", [[self.callStackSymbols componentsJoinedByString:@" | "] UTF8String]);
    if (o_exc_raise) ((void (*)(id, SEL))o_exc_raise)(self, _cmd);
}
static void SBHInstallGuestSafetyHooks(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method m1 = class_getInstanceMethod([NSObject class], @selector(valueForUndefinedKey:));
        if (m1) { o_vfuk = method_getImplementation(m1); method_setImplementation(m1, (IMP)h_vfuk); }
        Method m2 = class_getInstanceMethod([NSException class], @selector(raise));
        if (m2) { o_exc_raise = method_getImplementation(m2); method_setImplementation(m2, (IMP)h_exc_raise); }
        GUI_LOG("guest-safety: kvc=%d exception=%d", m1 != NULL, m2 != NULL);
    });
}

// ---------------------------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------------------------
int SBHGuestUIDriverStart(NSBundle *appBundle, NSString *appName) {
    @autoreleasepool {
        UIApplication *app = [UIApplication sharedApplication];
        UIWindowScene *scene = nil;
        for (UIScene *s in app.connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]]) { scene = (UIWindowScene *)s; break; }
        }
        g_hostScene = scene;
        GUI_LOG("driver: start app=%s bundle=%s scene=%p windows=%lu",
                appName.UTF8String ?: "-", appBundle.bundlePath.UTF8String ?: "-", scene,
                (unsigned long)app.windows.count);

        Class delegateClass = SBHFindGuestDelegateClass(appBundle);
        if (!delegateClass) {
            GUI_LOG("driver: no UIApplicationDelegate found in the guest image");
            return -1;
        }

        id delegate = [[delegateClass alloc] init];
        if (!delegate) {
            GUI_LOG("driver: delegate alloc/init failed");
            return -2;
        }

        // Window: from the guest's main storyboard when it has one (Sileo's delegate asserts that
        // the storyboard already produced a UITabBarController).
        NSString *sbName = appBundle.infoDictionary[@"UIMainStoryboardFile"];
        UIWindow *window = nil;
        if (sbName.length) {
            @try {
                UIStoryboard *sb = [UIStoryboard storyboardWithName:sbName bundle:appBundle];
                UIViewController *root = [sb instantiateInitialViewController];
                GUI_LOG("driver: storyboard=%s root=%s", sbName.UTF8String, root ? class_getName([root class]) : "(nil)");
                window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
                window.rootViewController = root;
            } @catch (NSException *e) {
                GUI_LOG("driver: storyboard threw %s", e.reason.UTF8String);
            }
        }
        if (!window) {
            GUI_LOG("driver: no storyboard window, creating a bare window");
            window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        }
        if (scene) window.windowScene = scene;
        window.windowLevel = UIWindowLevelNormal + 100;   // above the host's SpringBoard replica
        @try { [delegate setValue:window forKey:@"window"]; }
        @catch (NSException *e) { GUI_LOG("driver: setting delegate.window threw %s", e.reason.UTF8String); }

        g_guestWindow = window;
        g_guestDelegate = delegate;
        SBHInstallWindowsOrderHook();
        SBHInstallGuestSafetyHooks();

        // UIKit's launch order.
        @try {
            if ([delegate respondsToSelector:@selector(application:willFinishLaunchingWithOptions:)]) {
                [delegate application:app willFinishLaunchingWithOptions:@{}];
                GUI_LOG("driver: willFinishLaunching ok");
            }
            if ([delegate respondsToSelector:@selector(application:didFinishLaunchingWithOptions:)]) {
                [delegate application:app didFinishLaunchingWithOptions:@{}];
                GUI_LOG("driver: didFinishLaunchingWithOptions ok");
            }
            if ([delegate respondsToSelector:@selector(applicationDidFinishLaunching:)]) {
                [delegate applicationDidFinishLaunching:app];
                GUI_LOG("driver: applicationDidFinishLaunching ok");
            }
            if ([delegate respondsToSelector:@selector(applicationDidBecomeActive:)]) {
                [delegate applicationDidBecomeActive:app];
                GUI_LOG("driver: applicationDidBecomeActive ok");
            }
        } @catch (NSException *e) {
            GUI_LOG("driver: launch callback threw %s", e.reason.UTF8String);
        }

        SBHInstallOverlay(scene);
        SBHGuestUIShow(scene);
        SBHScheduleAutoSequence();
        GUI_LOG("driver: guest UI up window=%p root=%s", window,
                window.rootViewController ? class_getName([window.rootViewController class]) : "(nil)");
    }
    return 0;
}

// ---------------------------------------------------------------------------------------------
// Lifecycle forwarding (host app delegate -> guest delegate)
// ---------------------------------------------------------------------------------------------
void SBHGuestUIForwardLifecycle(const char *selectorName) {
    if (!g_guestDelegate) return;
    SEL sel = sel_registerName(selectorName);
    if (![g_guestDelegate respondsToSelector:sel]) return;
    @try {
        ((void (*)(id, SEL, UIApplication *))objc_msgSend)(g_guestDelegate, sel, [UIApplication sharedApplication]);
        GUI_LOG("lifecycle: forwarded %s", selectorName);
    } @catch (NSException *e) {
        GUI_LOG("lifecycle: %s threw %s", selectorName, e.reason.UTF8String);
    }
}

// ---------------------------------------------------------------------------------------------
// Evidence capture (SBHOST_GUEST_AUTOSEQ=1)
//
// Everything (home replica + guest) lives in this process, so we can render either window to a PNG
// and drive the full "guest -> home -> guest" round trip without touching the device.
// ---------------------------------------------------------------------------------------------
static void SBHCaptureWindow(UIWindow *w, NSString *name) {
    if (!w) { GUI_LOG("capture: %s (no window)", name.UTF8String); return; }
    @try {
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:w.bounds.size];
        UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
            [w drawViewHierarchyInRect:w.bounds afterScreenUpdates:YES];
        }];
        NSData *png = UIImagePNGRepresentation(image);
        NSString *path = [NSString stringWithFormat:@"%s/%@.png", getenv("TMPDIR") ?: "/tmp", name];
        BOOL ok = [png writeToFile:path atomically:YES];
        GUI_LOG("capture: %s -> %s bytes=%lu", name.UTF8String, ok ? path.UTF8String : "FAILED",
                (unsigned long)png.length);
    } @catch (NSException *e) {
        GUI_LOG("capture: %s threw %s", name.UTF8String, e.reason.UTF8String);
    }
}

static void SBHScheduleAutoSequence(void) {
    if (!getenv("SBHOST_GUEST_AUTOSEQ")) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        GUI_LOG("autoseq: 1) capture guest (Sileo fullscreen)");
        SBHCaptureWindow(g_guestWindow, @"seq1_guest");
        GUI_LOG("autoseq: 2) tap home overlay");
        SBHGuestUIReturnHome();
        SBHCaptureWindow(g_homeWindow, @"seq2_home");
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(14 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        GUI_LOG("autoseq: 3) re-tap Sileo icon (resume)");
        SBHGuestUIShow(nil);
        SBHCaptureWindow(g_guestWindow, @"seq3_resume");
        GUI_LOG("autoseq: done");
    });
}

// ---------------------------------------------------------------------------------------------
// UIApplication.windows ordering
//
// Sileo validates `UIApplication.shared.windows.first?.rootViewController as? UITabBarController`
// (FeaturedViewController.windowCheck) and iterates every window when the theme changes. In this
// host the first window would be the SpringBoard replica's window, so the guest's window must be
// reported first (and the host's windows hidden from that iteration).
// ---------------------------------------------------------------------------------------------
static IMP o_app_windows;
static NSArray *h_app_windows(UIApplication *self, SEL _cmd) {
    NSArray *w = o_app_windows ? ((NSArray *(*)(id, SEL))o_app_windows)(self, _cmd) : @[];
    if (g_guestWindow) {
        NSMutableArray *m = [NSMutableArray arrayWithObject:g_guestWindow];
        if (g_overlayWindow) [m addObject:g_overlayWindow];
        return m;
    }
    return w;
}
static void SBHInstallWindowsOrderHook(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method m = class_getInstanceMethod([UIApplication class], @selector(windows));
        if (m) { o_app_windows = method_getImplementation(m); method_setImplementation(m, (IMP)h_app_windows); }
        GUI_LOG("windows-hook: installed=%d", m != NULL);
    });
}

// ---------------------------------------------------------------------------------------------
// Entry point used by the host (SpringBoard replica icon tap)
// ---------------------------------------------------------------------------------------------
void SBHGuestInProcLaunchOrResume(UIWindowScene *scene, UIWindow *homeWindow) {
    SBHGuestUISetHomeWindow(homeWindow);
    if (SBHGuestUIIsRunning()) {
        GUI_LOG("tap: resuming in-process guest");
        SBHGuestUIShow(scene);
        return;
    }
    extern int SBHRunGuestAppUI(const char *appName, const char *containerUUID, int argc, char *argv[]);
    GUI_LOG("tap: loading guest in-process");
    int rc = SBHRunGuestAppUI("Sileo.app", "SileoData", 1, NULL);
    GUI_LOG("tap: SBHRunGuestAppUI returned %d (running=%d)", rc, SBHGuestUIIsRunning());
}
