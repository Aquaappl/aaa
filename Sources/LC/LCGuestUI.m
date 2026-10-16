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
#import "fishhook.h"
#include <spawn.h>
#include <sys/stat.h>
#include <dlfcn.h>
#include "../litehook/src/litehook.h"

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
static __weak UIView *g_launchIconView = nil;   // icon the guest was opened from (for the zoom)
static UIWindow *g_launchWindow = nil;          // opaque "launching" placeholder
static UIImageView *g_launchIconImageView = nil;
static UIActivityIndicatorView *g_launchSpinner = nil;
static UILabel *g_launchLabel = nil;
static UIView *g_switcherContent = nil;         // content view of the prepared switcher window
static UIWindow *g_switcherWindow = nil;        // app switcher
static UIImage *g_guestIconImage = nil;         // icon image shown in the switcher
static NSString *g_guestDisplayName = @"Sileo";
static BOOL g_guestBackgrounded = NO;           // hidden through the switcher's close button

static void SBHGuestUIReturnHome(void);
static void SBHGuestUIShowAppSwitcher(void);
static void SBHHideAppSwitcher(void);
static void SBHShowLaunchPlaceholder(UIWindowScene *scene, UIImage *icon, NSString *name);
static void SBHHideLaunchPlaceholder(void);
static void SBHPreparePlaceholderWindow(void);
static void SBHInstallSpawnHook(void);
static void SBHPrepareSwitcherWindow(void);
static UIImage *SBHRenderIconImage(UIView *iconView);
static void SBHGuestUIShow(UIWindowScene *scene);
static void SBHInstallOverlay(UIWindowScene *scene);
static void SBHAnimateGuestIn(UIWindowScene *scene, UIView *iconView);

// ---------------------------------------------------------------------------------------------
// Home-bar overlay
//
// The overlay is a *small* window that only covers the home-indicator strip at the bottom centre,
// so it can never swallow touches meant for the guest UI. (An earlier full-screen overlay with a
// pass-through hitTest did swallow them.)
// ---------------------------------------------------------------------------------------------
static void SBHGuestUIReturnHome(void);   // fwd
static void SBHScheduleAutoSequence(void); // fwd
static void SBHInstallWindowsOrderHook(void); // fwd

@interface SBHHomeBarTarget : NSObject
@end
@implementation SBHHomeBarTarget
+ (void)tap:(id)sender { (void)sender; if (g_guestWindow && !g_guestBackgrounded && g_guestVisible) SBHGuestUIReturnHome(); }
+ (void)doubleTap:(id)sender { (void)sender; SBHGuestUIShowAppSwitcher(); }
@end

@interface SBHAppSwitcherTarget : NSObject
@end
@implementation SBHAppSwitcherTarget
+ (void)dismissSwitcher:(id)sender { (void)sender; SBHHideAppSwitcher(); }
+ (void)selectCard:(id)sender {
    (void)sender;
    SBHHideAppSwitcher();
    if (!g_guestWindow) return;
    g_guestBackgrounded = NO;
    if (g_homeWindow) g_homeWindow.hidden = NO;
    SBHAnimateGuestIn(g_hostScene, g_launchIconView);
}
+ (void)closeCard:(id)sender {
    (void)sender;
    if (g_guestWindow) { g_guestWindow.hidden = YES; g_guestBackgrounded = YES; }
    if (g_homeWindow) [g_homeWindow makeKeyAndVisible];
    SBHHideAppSwitcher();
    GUI_LOG("switcher: guest moved to the background");
}
@end

// Public: install the home bar / switcher strip as soon as the host home exists, so the switcher
// is reachable from the home screen too.
void SBHGuestUIInstallHomeBar(UIWindowScene *scene) {
    if (scene) g_hostScene = scene;
    SBHInstallOverlay(scene);
    if (g_overlayWindow) g_overlayWindow.hidden = NO;
    SBHPreparePlaceholderWindow();
    SBHPrepareSwitcherWindow();
}

// Windows created long after launch never render in this host, so the launch placeholder and the
// app switcher are created here (hidden) and only populated/shown later.
static void SBHPreparePlaceholderWindow(void) {
    if (g_launchWindow) return;
    CGSize screen = [UIScreen mainScreen].bounds.size;
    UIWindow *w = [[UIWindow alloc] init];
    w.frame = CGRectMake(0, 0, screen.width, screen.height);
    if (g_hostScene) w.windowScene = g_hostScene;
    w.windowLevel = UIWindowLevelAlert + 5;
    w.backgroundColor = [UIColor blackColor];
    UIViewController *vc = [UIViewController new];
    vc.view = [[UIView alloc] initWithFrame:w.bounds];
    vc.view.backgroundColor = [UIColor blackColor];
    w.rootViewController = vc;

    CGFloat top = screen.height * 0.30;
    UIImageView *iv = [[UIImageView alloc] initWithFrame:CGRectMake((screen.width - 120.0) / 2.0, top, 120.0, 120.0)];
    iv.contentMode = UIViewContentModeScaleAspectFit;
    iv.layer.cornerRadius = 26.0;
    iv.layer.cornerCurve = kCACornerCurveContinuous;
    iv.clipsToBounds = YES;
    iv.hidden = YES;
    [vc.view addSubview:iv];
    UIActivityIndicatorView *sp = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleLarge];
    sp.color = [UIColor colorWithWhite:1.0 alpha:0.75];
    sp.frame = CGRectMake((screen.width - 37.0) / 2.0, top + 148.0, 37.0, 37.0);
    [vc.view addSubview:sp];
    UILabel *label = [[UILabel alloc] initWithFrame:CGRectMake(0, top + 196.0, screen.width, 22.0)];
    label.textAlignment = NSTextAlignmentCenter;
    label.textColor = [UIColor colorWithWhite:1.0 alpha:0.85];
    label.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightMedium];
    [vc.view addSubview:label];

    g_launchIconImageView = iv;
    g_launchSpinner = sp;
    g_launchLabel = label;
    w.hidden = YES;
    g_launchWindow = w;
    GUI_LOG("placeholder: window prepared");
}

static void SBHPrepareSwitcherWindow(void) {
    if (g_switcherWindow) return;
    CGSize screen = [UIScreen mainScreen].bounds.size;
    UIWindow *w = [[UIWindow alloc] init];
    w.frame = CGRectMake(0, 0, screen.width, screen.height);
    if (g_hostScene) w.windowScene = g_hostScene;
    w.windowLevel = UIWindowLevelAlert + 20;
    w.backgroundColor = [UIColor clearColor];
    UIViewController *vc = [UIViewController new];
    vc.view = [[UIView alloc] initWithFrame:w.bounds];
    vc.view.backgroundColor = [UIColor clearColor];   // the sheet brings its own dimming
    w.rootViewController = vc;
    w.hidden = YES;
    g_switcherWindow = w;
    g_switcherContent = vc.view;
    GUI_LOG("switcher: window prepared");
}

static void SBHInstallOverlay(UIWindowScene *scene) {
    if (g_overlayWindow) return;
    // The hit area is the home-indicator strip itself: full width, 34pt tall, entirely below the
    // guest's own tab bar (whose bottom edge is the 34pt safe-area inset), so it is easy to hit
    // without stealing taps from the guest UI. SBHOST_BAR_DEBUG=1 tints it for inspection.
    CGSize screen = [UIScreen mainScreen].bounds.size;
    CGFloat hitW = screen.width;
    CGFloat hitH = 34.0;
    BOOL debugTint = getenv("SBHOST_BAR_DEBUG") != NULL;
    UIWindow *w = [[UIWindow alloc] init];
    w.frame = CGRectMake(0, screen.height - hitH, hitW, hitH);
    if (scene) w.windowScene = scene;
    w.windowLevel = UIWindowLevelAlert + 10;
    w.backgroundColor = [UIColor clearColor];

    UIViewController *vc = [UIViewController new];
    vc.view = [[UIView alloc] initWithFrame:w.bounds];
    vc.view.backgroundColor = debugTint ? [UIColor colorWithRed:1.0 green:0.1 blue:0.1 alpha:0.28] : [UIColor clearColor];
    if (debugTint) {
        vc.view.layer.borderColor = [UIColor colorWithRed:1.0 green:0.1 blue:0.1 alpha:0.9].CGColor;
        vc.view.layer.borderWidth = 1.0;
    }
    w.rootViewController = vc;
    UITapGestureRecognizer *singleTap = [[UITapGestureRecognizer alloc] initWithTarget:[SBHHomeBarTarget class] action:@selector(tap:)];
    UITapGestureRecognizer *doubleTap = [[UITapGestureRecognizer alloc] initWithTarget:[SBHHomeBarTarget class] action:@selector(doubleTap:)];
    doubleTap.numberOfTapsRequired = 2;
    [singleTap requireGestureRecognizerToFail:doubleTap];
    [vc.view addGestureRecognizer:singleTap];
    [vc.view addGestureRecognizer:doubleTap];

    UIView *bar = [[UIView alloc] initWithFrame:CGRectMake((hitW - 140.0) / 2.0, hitH - 14.0, 140.0, 6.0)];
    bar.backgroundColor = [UIColor colorWithWhite:1.0 alpha:debugTint ? 0.9 : 0.5];
    bar.layer.cornerRadius = 3.0;
    bar.userInteractionEnabled = NO;
    [vc.view addSubview:bar];

    g_overlayWindow = w;
    GUI_LOG("overlay: installed window=%p level=%g frame=%.0f,%.0f,%.0f,%.0f bar=%.0f,%.0f debugTint=%d",
            w, (double)w.windowLevel, w.frame.origin.x, w.frame.origin.y, w.frame.size.width, w.frame.size.height,
            bar.frame.origin.x, bar.frame.origin.y, (int)debugTint);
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

// ---------------------------------------------------------------------------------------------
// Stock-like open/close animation
//
// The guest window is zoomed from (and back into) the tapped icon's frame, with the icon's corner
// radius morphing into the screen corners, while the icon itself fades out (open) or bounces back
// (close) — the same shape of transition SpringBoard uses. `SBHOST_ANIM_SLOW=1` stretches the
// durations so the transition can be captured mid-flight.
// ---------------------------------------------------------------------------------------------
static double SBHAnimScale(void) { return getenv("SBHOST_ANIM_SLOW") ? 6.0 : 1.0; }
static CGFloat SBHIconCornerRadius(UIView *iconView) {
    CGFloat side = MIN(iconView.bounds.size.width, iconView.bounds.size.height);
    return side > 1 ? side * 0.2237 : 0;
}

// Frame of the tapped icon in the guest window's coordinate space (both windows are full screen in
// the same scene, so the conversion is exact).
static BOOL SBHIconFrameInWindow(UIView *iconView, UIWindow *window, CGRect *outFrame) {
    if (!iconView || !iconView.window || !window) return NO;
    CGRect frame = [iconView convertRect:iconView.bounds toView:window];
    if (frame.size.width < 2 || frame.size.height < 2) return NO;
    *outFrame = frame;
    return YES;
}

static void SBHAnimateGuestIn(UIWindowScene *scene, UIView *iconView) {
    UIWindow *g = g_guestWindow;
    if (!g) return;
    CGSize screen = [UIScreen mainScreen].bounds.size;
    if (scene && !g.windowScene) g.windowScene = scene;
    if (g_overlayWindow) {
        if (scene && !g_overlayWindow.windowScene) g_overlayWindow.windowScene = scene;
        g_overlayWindow.hidden = NO;    // always available (single tap = home, double = switcher)
    }

    // Keep the window itself at the screen geometry: transforming a UIWindow makes UIKit rewrite its
    // bounds (that is how the guest window ended up 2701x12648 and the screen went black). The zoom
    // is applied to the content view instead.
    g.transform = CGAffineTransformIdentity;
    g.bounds = CGRectMake(0, 0, screen.width, screen.height);
    g.center = CGPointMake(screen.width / 2.0, screen.height / 2.0);
    g.alpha = 1.0;
    g.hidden = NO;
    [g makeKeyAndVisible];

    UIView *content = g.rootViewController.view;
    CGPoint targetCenter = CGPointMake(screen.width / 2.0, screen.height / 2.0);
    CGRect iconFrame = CGRectZero;
    BOOL haveIcon = SBHIconFrameInWindow(iconView, g, &iconFrame);
    CGFloat startScaleX = haveIcon ? iconFrame.size.width / screen.width : 0.92;
    CGFloat startScaleY = haveIcon ? iconFrame.size.height / screen.height : 0.92;
    CGPoint startCenter = haveIcon ? CGPointMake(CGRectGetMidX(iconFrame), CGRectGetMidY(iconFrame)) : targetCenter;
    CGFloat startRadius = haveIcon ? SBHIconCornerRadius(iconView) : 0;

    if (content) {
        content.layer.masksToBounds = YES;
        content.layer.cornerCurve = kCACornerCurveContinuous;
        content.layer.cornerRadius = startRadius;
        content.transform = CGAffineTransformMakeScale(startScaleX, startScaleY);
        content.center = startCenter;
    }

    g_launchIconView = iconView;
    double dur = 0.5 * SBHAnimScale();
    GUI_LOG("anim: open from %s (scale %.2fx%.2f radius %.1f dur %.2fs)", haveIcon ? "icon" : "center",
            startScaleX, startScaleY, startRadius, dur);
    [UIView animateWithDuration:dur delay:0 usingSpringWithDamping:0.86 initialSpringVelocity:0.35
                        options:UIViewAnimationOptionCurveEaseOut animations:^{
        if (content) {
            content.transform = CGAffineTransformIdentity;
            content.center = targetCenter;
            content.layer.cornerRadius = 0;
        }
        if (iconView) { iconView.alpha = 0.0; iconView.transform = CGAffineTransformMakeScale(1.15, 1.15); }
    } completion:^(BOOL finished) {
        if (content) {
            content.layer.masksToBounds = NO;
            content.layer.cornerRadius = 0;
            content.transform = CGAffineTransformIdentity;
            content.bounds = CGRectMake(0, 0, screen.width, screen.height);
            content.center = targetCenter;
        }
        if (iconView) iconView.transform = CGAffineTransformIdentity;
        GUI_LOG("anim: open done frame=%.0f,%.0f,%.0f,%.0f", g.frame.origin.x, g.frame.origin.y, g.frame.size.width, g.frame.size.height);
    }];
    g_guestVisible = YES;
}

void SBHGuestUIShow(UIWindowScene *scene) {
    SBHAnimateGuestIn(scene, nil);
}

static void SBHGuestUIReturnHome(void) {
    UIWindow *g = g_guestWindow;
    if (!g) return;
    CGSize screen = [UIScreen mainScreen].bounds.size;
    g_guestVisible = NO;
    if (g_homeWindow) [g_homeWindow makeKeyAndVisible];   // revealed as the guest shrinks

    UIView *content = g.rootViewController.view;
    UIView *iconView = g_launchIconView;
    CGRect iconFrame = CGRectZero;
    BOOL haveIcon = SBHIconFrameInWindow(iconView, g, &iconFrame);
    CGFloat endScaleX = haveIcon ? iconFrame.size.width / screen.width : 0.92;
    CGFloat endScaleY = haveIcon ? iconFrame.size.height / screen.height : 0.92;
    CGPoint endCenter = haveIcon ? CGPointMake(CGRectGetMidX(iconFrame), CGRectGetMidY(iconFrame))
                                 : CGPointMake(screen.width / 2.0, screen.height / 2.0);
    CGFloat endRadius = haveIcon ? SBHIconCornerRadius(iconView) : 0;

    if (content) {
        content.layer.masksToBounds = YES;
        content.layer.cornerCurve = kCACornerCurveContinuous;
    }
    double dur = 0.34 * SBHAnimScale();
    GUI_LOG("anim: close to %s (dur %.2fs)", haveIcon ? "icon" : "center", dur);
    [UIView animateWithDuration:dur delay:0 options:UIViewAnimationOptionCurveEaseInOut animations:^{
        if (content) {
            content.transform = CGAffineTransformMakeScale(endScaleX, endScaleY);
            content.center = endCenter;
            content.layer.cornerRadius = endRadius;
        }
        if (iconView) iconView.alpha = 1.0;
    } completion:^(BOOL finished) {
        g.hidden = YES;
        if (content) {
            content.transform = CGAffineTransformIdentity;
            content.layer.cornerRadius = 0;
            content.layer.masksToBounds = NO;
            content.bounds = CGRectMake(0, 0, screen.width, screen.height);
            content.center = CGPointMake(screen.width / 2.0, screen.height / 2.0);
        }
        if (iconView) {
            iconView.transform = CGAffineTransformMakeScale(1.12, 1.12);
            [UIView animateWithDuration:0.28 * SBHAnimScale() delay:0 usingSpringWithDamping:0.55
                  initialSpringVelocity:0.6 options:0 animations:^{
                iconView.transform = CGAffineTransformIdentity;
            } completion:nil];
        }
        GUI_LOG("anim: close done (guest still alive, window hidden)");
    }];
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

        SBHInstallSpawnHook();
        SBHInstallOverlay(scene);
        SBHHideLaunchPlaceholder();
        SBHAnimateGuestIn(scene, g_launchIconView);
        SBHScheduleAutoSequence();
        if (getenv("SBHOST_SWITCHER_AT")) {
            // Diagnostic: open the app switcher without a device double-tap.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                SBHGuestUIShowAppSwitcher();
            });
        }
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

// Finds the icon view for a bundle identifier inside a window's view tree (used by the auto
// sequence so the resume animation starts from the real Sileo icon, like a tap would).
static UIView *SBHFindIconViewForBundleInView(UIView *root, NSString *needle) {
    if (!root || !needle) return nil;
    NSMutableArray *stack = [NSMutableArray arrayWithObject:root];
    while (stack.count) {
        UIView *v = stack.lastObject;
        [stack removeLastObject];
        if ([NSStringFromClass([v class]) containsString:@"SBIconView"]) {
            NSString *bid = nil;
            @try {
                id icon = [v valueForKey:@"icon"];
                for (NSString *key in @[@"applicationBundleIdentifier", @"bundleIdentifier", @"applicationIdentifier"]) {
                    @try {
                        id value = [icon valueForKey:key];
                        if ([value isKindOfClass:[NSString class]] && [value length]) { bid = value; break; }
                    } @catch (NSException *e) {}
                }
                if (!bid) {
                    @try {
                        id app = [icon valueForKey:@"application"];
                        id value = [app valueForKey:@"bundleIdentifier"];
                        if ([value isKindOfClass:[NSString class]]) bid = value;
                    } @catch (NSException *e) {}
                }
            } @catch (NSException *e) {}
            if (bid.length && [bid rangeOfString:needle].location != NSNotFound) return v;
        }
        [stack addObjectsFromArray:v.subviews];
    }
    return nil;
}

static UIView *SBHFindIconViewForBundle(NSString *needle) {
    NSMutableArray *roots = [NSMutableArray array];
    if (g_homeWindow) [roots addObject:g_homeWindow];
    if (g_hostScene) [roots addObjectsFromArray:g_hostScene.windows];
    [roots addObjectsFromArray:[UIApplication sharedApplication].windows];
    NSMutableSet *seen = [NSMutableSet set];
    for (UIWindow *w in roots) {
        if (!w || [seen containsObject:w]) continue;
        [seen addObject:w];
        UIView *found = SBHFindIconViewForBundleInView(w, needle);
        if (found) return found;
    }
    return nil;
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
        // Use the real Sileo icon view as the animation origin, like a real tap would.
        UIView *iconView = SBHFindIconViewForBundle(@"Sileo");
        GUI_LOG("autoseq: 3) re-tap Sileo icon (resume, icon=%s)", iconView ? class_getName([iconView class]) : "-");
        SBHAnimateGuestIn(nil, iconView);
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
    // Reorder, do not filter: Sileo only needs its window first, and dropping the other windows from
    // this list made UIKit stop rendering them (the app switcher window never appeared).
    if (g_guestWindow && w.count && [w containsObject:g_guestWindow] && w.firstObject != g_guestWindow) {
        NSMutableArray *m = [w mutableCopy];
        [m removeObject:g_guestWindow];
        [m insertObject:g_guestWindow atIndex:0];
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
// Launch placeholder
//
// The guest load (dlopen + bundle load) blocks the main thread for about a second. Showing the app
// icon on an opaque window first makes the wait look like iOS's launch image instead of a freeze.
// ---------------------------------------------------------------------------------------------
static UIImage *SBHRenderIconImage(UIView *iconView) {
    if (!iconView) return nil;
    CGRect b = iconView.bounds;
    if (b.size.width < 2 || b.size.height < 2) return nil;
    @try {
        UIGraphicsImageRenderer *r = [[UIGraphicsImageRenderer alloc] initWithSize:b.size];
        return [r imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
            [iconView drawViewHierarchyInRect:b afterScreenUpdates:NO];
        }];
    } @catch (NSException *e) {
        return nil;
    }
}

static void SBHShowLaunchPlaceholder(UIWindowScene *scene, UIImage *icon, NSString *name) {
    SBHPreparePlaceholderWindow();
    if (!g_launchWindow) return;
    if (scene && !g_launchWindow.windowScene) g_launchWindow.windowScene = scene;
    g_launchIconImageView.image = icon;
    g_launchIconImageView.hidden = (icon == nil);
    g_launchLabel.text = name.length ? name : @"起動中…";
    [g_launchSpinner startAnimating];
    g_launchWindow.alpha = 1.0;
    g_launchWindow.hidden = NO;
    GUI_LOG("placeholder: shown (%s)", (name ?: @"-").UTF8String);
}

static void SBHHideLaunchPlaceholder(void) {
    if (!g_launchWindow || g_launchWindow.hidden) return;
    [g_launchSpinner stopAnimating];
    g_launchWindow.hidden = YES;
    GUI_LOG("placeholder: hidden");
}

// A sheet with a list of the running apps (the user asked for a list, not cards).
@interface SBHAppListViewController : UIViewController <UITableViewDataSource, UITableViewDelegate>
@end

@implementation SBHAppListViewController
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"実行中のアプリ";
    self.view.backgroundColor = [UIColor systemBackgroundColor];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                                                                                           target:self action:@selector(done)];
    UITableView *tv = [[UITableView alloc] initWithFrame:self.view.bounds style:UITableViewStyleInsetGrouped];
    tv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    tv.dataSource = self;
    tv.delegate = self;
    tv.rowHeight = 68.0;
    [self.view addSubview:tv];
}
- (void)done { [self dismissViewControllerAnimated:YES completion:nil]; }

- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)section {
    return g_guestWindow ? 1 : 0;
}
- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *ident = @"guest";
    UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:ident];
    if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:ident];
    cell.imageView.image = g_guestIconImage;
    if (!cell.imageView.image) {
        cell.imageView.image = [UIImage systemImageNamed:@"app.fill"];
    }
    cell.imageView.layer.cornerRadius = 12.0;
    cell.imageView.layer.cornerCurve = kCACornerCurveContinuous;
    cell.imageView.clipsToBounds = YES;
    cell.textLabel.text = g_guestDisplayName;
    cell.detailTextLabel.text = g_guestBackgrounded ? @"バックグラウンド" : @"実行中";
    cell.detailTextLabel.textColor = g_guestBackgrounded ? [UIColor secondaryLabelColor] : [UIColor systemGreenColor];
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    return cell;
}
- (NSString *)tableView:(UITableView *)tv titleForHeaderInSection:(NSInteger)section {
    return @"タップで切り替え / 左スワイプでバックグラウンドへ";
}
- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tv deselectRowAtIndexPath:indexPath animated:YES];
    [SBHAppSwitcherTarget selectCard:nil];
}
- (UISwipeActionsConfiguration *)tableView:(UITableView *)tv trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath {
    UIContextualAction *close = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleDestructive
                                                                        title:@"バックグラウンド"
                                                                      handler:^(UIContextualAction *action, UIView *src, void (^completion)(BOOL)) {
        [SBHAppSwitcherTarget closeCard:nil];
        completion(YES);
    }];
    return [UISwipeActionsConfiguration configurationWithActions:@[close]];
}
@end

static void SBHGuestUIShowAppSwitcher(void) {
    SBHPrepareSwitcherWindow();
    UIWindow *w = g_switcherWindow;
    if (!w || !w.rootViewController) return;
    if (w.rootViewController.presentedViewController) return;   // already showing
    w.hidden = NO;
    w.alpha = 1.0;

    SBHAppListViewController *list = [SBHAppListViewController new];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:list];
    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    if (@available(iOS 15.0, *)) {
        UISheetPresentationController *sheet = nav.sheetPresentationController;
        if (sheet) {
            sheet.detents = @[UISheetPresentationControllerDetent.mediumDetent, UISheetPresentationControllerDetent.largeDetent];
            sheet.prefersGrabberVisible = YES;
            sheet.preferredCornerRadius = 26.0;
        }
    }
    [w.rootViewController presentViewController:nav animated:YES completion:nil];
    GUI_LOG("switcher: sheet presented (guest=%d backgrounded=%d)", g_guestWindow != nil, (int)g_guestBackgrounded);
}

static void SBHHideAppSwitcher(void) {
    if (!g_switcherWindow) return;
    UIViewController *host = g_switcherWindow.rootViewController;
    if (host.presentedViewController) {
        [host dismissViewControllerAnimated:YES completion:^{ g_switcherWindow.hidden = YES; }];
    } else {
        g_switcherWindow.hidden = YES;
    }
    GUI_LOG("switcher: hidden");
}

// ---------------------------------------------------------------------------------------------
// Procursus bootstrap support
//
// The bootstrap is deployed into the fakefs at <container>/Documents/fakefs/var/jb (the host maps
// /var/jb there for file APIs), and Sileo only sees it as a rootless bootstrap when
// /var/jb/.procursus_strapped exists - which the fakefs provides. Sileo then spawns its tools as
// /var/jb/usr/bin/dpkg etc. through posix_spawn, which the fakefs cannot intercept (a child process
// has no access to our hooks), so posix_spawn is rewritten here:
//   * /var/jb/<x> -> <fakefs root>/var/jb/<x>
//   * DPKG_ADMINDIR and PATH are pointed at the mapped prefix
//   * the "run as root" persona attributes are dropped (a sandboxed app cannot take uid 0; the
//     tools then run as the app user inside the container).
// ---------------------------------------------------------------------------------------------
extern const char *SBHFakefsRoot(void);

static int (*o_posix_spawn)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                            const posix_spawnattr_t *, char *const[], char *const[]);

static int h_posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fileActions,
                         const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    const char *root = SBHFakefsRoot();
    char mapped[1024];
    const char *usePath = path;
    if (root && root[0] && path && strncmp(path, "/var/jb/", 8) == 0) {
        snprintf(mapped, sizeof(mapped), "%s%s", root, path);
        struct stat st;
        if (stat(mapped, &st) == 0) usePath = mapped;
    }

    char prefix[1024];
    snprintf(prefix, sizeof(prefix), "%s/var/jb", root ? root : "");
    char pathVar[1400], adminVar[1200];
    snprintf(pathVar, sizeof(pathVar), "PATH=%s/usr/bin:%s/usr/sbin:%s/bin:%s/usr/local/bin", prefix, prefix, prefix, prefix);
    snprintf(adminVar, sizeof(adminVar), "DPKG_ADMINDIR=%s/Library/dpkg", prefix);

    int n = 0;
    while (envp && envp[n]) n++;
    char **newEnv = calloc((size_t)n + 3, sizeof(char *));
    int k = 0;
    for (int i = 0; i < n; i++) {
        if (strncmp(envp[i], "PATH=", 5) == 0) continue;
        if (strncmp(envp[i], "DPKG_ADMINDIR=", 14) == 0) continue;
        newEnv[k++] = envp[i];
    }
    newEnv[k++] = pathVar;
    newEnv[k++] = adminVar;
    newEnv[k] = NULL;

    posix_spawnattr_t fresh;
    posix_spawnattr_init(&fresh);
    errno = 0;
    int status = o_posix_spawn ? o_posix_spawn(pid, usePath, fileActions, &fresh, argv, newEnv) : -1;
    int savedErrno = errno;
    GUI_LOG("spawn: %s -> %s status=%d errno=%d(%s) pid=%d", path ?: "-", usePath, status, savedErrno,
            strerror(savedErrno), pid ? *pid : -1);
    free(newEnv);
    return status;
}

extern void *SBHSym(const char *name);
extern void litehook_rebind_symbol(const mach_header_u *targetHeader, void *replacee, void *replacement,
                                   bool (*exceptionFilter)(const mach_header_u *header));

static void SBHInstallSpawnHook(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // fishhook cannot rebind chained-fixup binaries (it returned 0 here), so use litehook, the
        // same mechanism the host already uses for other symbols.
        // The original must come from dlsym (litehook only rewrites symbol *references*, so dlsym
        // still returns the real implementation); SBHSym() returned NULL here.
        o_posix_spawn = (int (*)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                                 const posix_spawnattr_t *, char *const[], char *const[]))dlsym(RTLD_DEFAULT, "posix_spawn");
        if (!o_posix_spawn || (void *)o_posix_spawn == (void *)h_posix_spawn) {
            o_posix_spawn = (int (*)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                                     const posix_spawnattr_t *, char *const[], char *const[]))SBHSym("posix_spawn");
        }
        litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)posix_spawn, (void *)h_posix_spawn, NULL);
        GUI_LOG("spawn hook: orig=%p fakefsRoot=%s", o_posix_spawn, SBHFakefsRoot() ?: "-");
    });
}

// ---------------------------------------------------------------------------------------------
// Entry point used by the host (SpringBoard replica icon tap)
// ---------------------------------------------------------------------------------------------
void SBHGuestInProcLaunchOrResume(UIWindowScene *scene, UIWindow *homeWindow, UIView *iconView) {
    SBHGuestUISetHomeWindow(homeWindow);
    if (SBHGuestUIIsRunning()) {
        GUI_LOG("tap: resuming in-process guest (icon=%s)", iconView ? class_getName([iconView class]) : "-");
        SBHAnimateGuestIn(scene, iconView);
        return;
    }
    extern int SBHRunGuestAppUI(const char *appName, const char *containerUUID, int argc, char *argv[]);
    GUI_LOG("tap: loading guest in-process (icon=%s)", iconView ? class_getName([iconView class]) : "-");
    g_launchIconView = iconView;
    g_guestBackgrounded = NO;
    g_guestIconImage = SBHRenderIconImage(iconView);
    if (iconView) {
        [UIView animateWithDuration:0.12 animations:^{ iconView.transform = CGAffineTransformMakeScale(0.88, 0.88); }];
    }
    // Opaque launch placeholder: the load below blocks the main thread, so show the icon (like iOS's
    // launch image) instead of a frozen screen.
    SBHShowLaunchPlaceholder(scene, g_guestIconImage, g_guestDisplayName);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.16 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        int rc = SBHRunGuestAppUI("Sileo.app", "SileoData", 1, NULL);
        GUI_LOG("tap: SBHRunGuestAppUI returned %d (running=%d)", rc, SBHGuestUIIsRunning());
        if (!SBHGuestUIIsRunning()) {
            SBHHideLaunchPlaceholder();
            if (iconView) [UIView animateWithDuration:0.2 animations:^{ iconView.transform = CGAffineTransformIdentity; }];
        }
    });
}
