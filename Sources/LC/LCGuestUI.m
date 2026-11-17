//
//  LCGuestUI.m
//  KAGURA
//
//  KAGURA Phase 3: run a guest app's UI *inside the host process*.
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
#import <notify.h>
#import "KGRuntime.h"
#import <objc/runtime.h>
#import <objc/message.h>
#import "Tweaks.h"
#import "fishhook.h"
#import "KGExecBridge.h"
#import "KGAPTPayload.h"
#import "GuestHost.h"
#import "KGLocalizedText.h"
#include <spawn.h>
#include <sys/stat.h>
#include <dlfcn.h>
#include "../litehook/src/litehook.h"

#define GUI_LOG(...) KGGuestLogf(__VA_ARGS__)

#include <setjmp.h>
static jmp_buf        g_guestExitJmp;
static volatile int   g_guestExitArmed = 0;
static volatile int   g_guestExitCode = 0;

// Called from the global exit/_exit/abort hooks. While a guest's launch callbacks run,
// a guest exit must unwind back to the driver instead of terminating KAGURA; otherwise an
// in-process guest (Sileo) that calls exit() would take the whole host down with it.
int KGGuestUIHandleExit(int code) {
    if (!g_guestExitArmed) return 0;
    g_guestExitArmed = 0;
    g_guestExitCode = code;
    GUI_LOG("driver: guest exit(%d) trapped", code);
    longjmp(g_guestExitJmp, 1);
    return 1;
}

// ---------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------
static UIWindow *g_guestWindow = nil;
static id g_guestDelegate = nil;
static id g_guestSceneDelegate = nil;   // scene-manifest guests: we drive scene(_:willConnectTo:) ourselves
static NSString *g_guestExecutablePath = nil;
static UIWindow *g_overlayWindow = nil;
static UIWindow *g_homeWindow = nil;      // host home window, restored by the overlay
static UIWindowScene *g_hostScene = nil;
static BOOL g_guestVisible = NO;
static BOOL g_guestStarting = NO;
static IMP g_originalAppDelegateGetter;
static id KGGuestAppDelegateGetter(UIApplication *app, SEL selector) {
    if (g_guestDelegate && (g_guestStarting || g_guestVisible || g_guestExitArmed)) return g_guestDelegate;
    return g_originalAppDelegateGetter
        ? ((id (*)(id, SEL))g_originalAppDelegateGetter)(app, selector) : nil;
}

static void KGInstallGuestDelegateGetter(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method method = class_getInstanceMethod(UIApplication.class, @selector(delegate));
        if (method) g_originalAppDelegateGetter = method_setImplementation(method, (IMP)KGGuestAppDelegateGetter);
    });
}
static __weak UIView *g_launchIconView = nil;   // icon the guest was opened from (for the zoom)
static UIWindow *g_launchWindow = nil;          // opaque "launching" placeholder
static UIImageView *g_launchIconImageView = nil;
static UIActivityIndicatorView *g_launchSpinner = nil;
static UILabel *g_launchLabel = nil;
static UIView *g_switcherContent = nil;         // content view of the prepared switcher window
static UIWindow *g_switcherWindow = nil;        // app switcher
static UIImage *g_guestIconImage = nil;         // icon image shown in the switcher
static NSString *g_guestDisplayName = @"Sileo";
// Launch target: which guest app + data container the in-process driver should load.
// Default mirrors the original Sileo-only behaviour; the host sets this per icon tap.
static NSString *g_targetAppName = @"Sileo.app";
static NSString *g_targetContainer = @"SileoData";
static NSString *g_loadedAppName = nil;
static NSString *g_loadedContainer = nil;
void KGGuestUISetLaunchTarget(const char *appName, const char *containerUUID, const char *displayName) {
    if (appName && appName[0]) g_targetAppName = [NSString stringWithUTF8String:appName];
    if (containerUUID && containerUUID[0]) g_targetContainer = [NSString stringWithUTF8String:containerUUID];
    if (displayName && displayName[0]) g_guestDisplayName = [NSString stringWithUTF8String:displayName];
    // The appex backend consumes KAGURA_GUEST_TARGET; keep both backends in sync.
    NSString *spec = [NSString stringWithFormat:@"%@:%@:%@", g_targetAppName, g_targetContainer, g_guestDisplayName];
    setenv("KAGURA_GUEST_TARGET", spec.UTF8String, 1);
    GUI_LOG("launch target: app=%s container=%s name=%s", g_targetAppName.UTF8String,
            g_targetContainer.UTF8String, g_guestDisplayName.UTF8String);
}
static BOOL g_guestBackgrounded = NO;           // hidden through the switcher's close button

static void KGGuestUIReturnHome(void);
static void KGGuestUIShowAppSwitcher(void);
static void KGHideAppSwitcher(void);
static void KGShowLaunchPlaceholder(UIWindowScene *scene, UIImage *icon, NSString *name);
static void KGHideLaunchPlaceholder(void);
static void KGPreparePlaceholderWindow(void);
static void KGInstallSpawnHook(void);
static void KGPrepareSwitcherWindow(void);
static UIImage *KGRenderIconImage(UIView *iconView);
static void KGGuestUIShow(UIWindowScene *scene);
static void KGInstallOverlay(UIWindowScene *scene);
static void KGAnimateGuestIn(UIWindowScene *scene, UIView *iconView);
static void KGScheduleAutoTap(void);
void KGInstallTouchDebugHook(void);
static void KGInstallMakeKeyHook(void);
static void KGInstallSceneTrace(void);
static void KGInstallGuestSceneActivationHook(void);
static void KGInstallGuestAppDelegateTabHooks(Class delegateClass);
static void KGInstallGuestAppDelegateSettingsHook(Class delegateClass);
static void KGInstallGuestToolbarHooks(void);
static void KGInstallGuestHomeGestures(UIWindow *window);
static UIView *KGFindGuestTerminalKeyInput(UIView *view, NSUInteger depth);
static void KGDumpGuestViewTree(UIView *root);
static void KGDumpGuestViewText(UIView *view, NSUInteger depth, int *budget);
static void KGInstallGuestActivationHooks(UIWindowScene *scene);
static void KGInstallKeyboardNotificationLogging(void);
static void KGInstallFBUpdatePatch(void);
static void KGInstallKeyboardSceneDelegate(void);
static void KGInstallNoSystemKeyboardHook(void);
static void KGInstallGuestFieldFocusHook(void);
static unsigned long KGKeyboardWillShowCount(void);
static unsigned long KGKeyboardDidShowCount(void);
static UIView *KGFindFirstTextInput(UIView *view, NSUInteger depth);
static void KGInstallGuestTransitionHooks(void);
static BOOL KGShouldSuppressGuestTransitions(NSBundle *appBundle);
static BOOL g_suppressGuestTransitions;
static void KGStartMainQueueWatch(void);
static void KGScheduleGuestUIProbe(void);
static void KGLogKeyboardState(const char *tag, UIView *field);
extern BOOL g_sbhSuppressMakeKey;

// ---------------------------------------------------------------------------------------------
// Home-bar overlay
//
// The overlay is a *small* window that only covers the home-indicator strip at the bottom centre,
// so it can never swallow touches meant for the guest UI. (An earlier full-screen overlay with a
// pass-through hitTest did swallow them.)
// ---------------------------------------------------------------------------------------------
static void KGGuestUIReturnHome(void);   // fwd
static void KGScheduleAutoSequence(void); // fwd
static void KGInstallWindowsOrderHook(void); // fwd
static void KGGuestKeyboardPrepare(void);
static void KGGuestKeyboardToggle(void);
static void KGGuestKeyboardHide(void);
static UIView *KGGuestKeyboardInputTarget(void);
static BOOL KGIsTerminalKeyInput(UIView *view);
static BOOL g_kbdShift, g_kbdCtrl;

// Host-built on-screen keyboard for the in-process guest. It is the fallback used when the
// system keyboard is suppressed (KAGURA_NO_SYSKEYBOARD=1): keys are injected into the focused
// responder via -insertText:/-deleteBackward. It is not an IME: conversion, selection UI and
// secure-input semantics are out of scope. With the default configuration UIKit's own keyboard
// is requested instead (see KGSystemKeyboardSuppressed).
@interface KGKeyboardTarget : NSObject @end
@implementation KGKeyboardTarget
+ (void)keyTapped:(UIButton *)button {
    NSString *key = button.titleLabel.text ?: @"";
    UIView *input = KGGuestKeyboardInputTarget();
    if (!input) { GUI_LOG("guest keyboard: key '%s' dropped (no focused responder)", key.UTF8String); return; }
    if ([key isEqualToString:@"Hide"]) { KGGuestKeyboardHide(); return; }
    if ([key isEqualToString:@"⇧"]) { g_kbdShift = !g_kbdShift; button.backgroundColor = g_kbdShift ? [UIColor colorWithWhite:0.55 alpha:1] : [UIColor colorWithWhite:0.3 alpha:1]; return; }
    if ([key isEqualToString:@"Ctrl"]) { g_kbdCtrl = !g_kbdCtrl; button.backgroundColor = g_kbdCtrl ? [UIColor colorWithWhite:0.55 alpha:1] : [UIColor colorWithWhite:0.3 alpha:1]; return; }

    BOOL terminal = KGIsTerminalKeyInput(input);
    NSString *send = key;
    if ([key isEqualToString:@"Space"]) send = @" ";
    else if ([key isEqualToString:@"Tab"]) send = @"\t";
    else if ([key isEqualToString:@"Esc"]) {
        if (!terminal) { GUI_LOG("guest keyboard: Esc ignored for text client"); return; }
        send = @"\x1b";
    } else if ([key isEqualToString:@"←"] || [key isEqualToString:@"↑"] || [key isEqualToString:@"↓"] || [key isEqualToString:@"→"]) {
        if (!terminal) { GUI_LOG("guest keyboard: arrow ignored for text client"); return; }
        unichar letter = [key isEqualToString:@"←"] ? 'D' : [key isEqualToString:@"↑"] ? 'A' : [key isEqualToString:@"↓"] ? 'B' : 'C';
        send = [NSString stringWithFormat:@"\x1b[%C", letter];
    } else if ([key isEqualToString:@"⌫"]) {
        ((void (*)(id, SEL))objc_msgSend)(input, @selector(deleteBackward));
        return;
    } else if ([key isEqualToString:@"⏎"]) {
        if (terminal) {
            send = @"\r";
        } else {
            // Text client: run the delegate's return handling, then dismiss the keyboard.
            BOOL handled = NO;
            if ([input isKindOfClass:UITextField.class]) {
                UITextField *field = (UITextField *)input;
                id<UITextFieldDelegate> delegate = field.delegate;
                if ([delegate respondsToSelector:@selector(textFieldShouldReturn:)])
                    handled = [delegate textFieldShouldReturn:field];
            } else if ([input isKindOfClass:UITextView.class]) {
                handled = YES;
            }
            [input resignFirstResponder];
            KGGuestKeyboardHide();
            GUI_LOG("guest keyboard: return -> resign text client (delegate handled=%d)", handled);
            return;
        }
    }
    if (g_kbdShift && send.length == 1) { send = send.uppercaseString; g_kbdShift = NO; }
    if (g_kbdCtrl && send.length == 1) {
        unichar c = [send characterAtIndex:0];
        unichar ctrl = c & 0x1f;
        send = [NSString stringWithCharacters:&ctrl length:1];
        g_kbdCtrl = NO;
    }
    ((void (*)(id, SEL, id))objc_msgSend)(input, @selector(insertText:), send);
}

// Long-press on backspace repeats deletion (terminal usability).
+ (void)backspaceHeld:(UILongPressGestureRecognizer *)gesture {
    if (gesture.state != UIGestureRecognizerStateBegan) return;
    if (!KGGuestKeyboardInputTarget()) return;
    __block BOOL stopped = NO;
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                                     dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0));
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC),
                              120 * NSEC_PER_MSEC, 30 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{
        if (stopped) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            if (stopped) return;
            UIView *target = KGGuestKeyboardInputTarget();
            if (target) ((void (*)(id, SEL))objc_msgSend)(target, @selector(deleteBackward));
        });
    });
    dispatch_resume(timer);
    // Stop when the touch ends.
    __weak UILongPressGestureRecognizer *weakGesture = gesture;
    dispatch_async(dispatch_get_main_queue(), ^{
        NSTimeInterval deadline = [NSDate date].timeIntervalSince1970 + 30.0;
        while (weakGesture && weakGesture.state != UIGestureRecognizerStateEnded &&
               weakGesture.state != UIGestureRecognizerStateCancelled &&
               [NSDate date].timeIntervalSince1970 < deadline) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
        stopped = YES;
        dispatch_source_cancel(timer);
    });
}
@end

@interface KGHomeBarTarget : NSObject
@end
@implementation KGHomeBarTarget
+ (void)tap:(id)sender {
    (void)sender;
    GUI_LOG("home bar tap guest=%d backgrounded=%d visible=%d", g_guestWindow != nil,
            (int)g_guestBackgrounded, (int)g_guestVisible);
    if (g_guestWindow && !g_guestBackgrounded && g_guestVisible) KGGuestUIReturnHome();
}
+ (void)doubleTap:(id)sender { (void)sender; KGGuestUIShowAppSwitcher(); }
+ (void)homeSwipe:(UIPanGestureRecognizer *)gesture {
    if (gesture.state != UIGestureRecognizerStateEnded || !g_guestWindow || g_guestBackgrounded || !g_guestVisible) return;
    CGPoint delta = [gesture translationInView:gesture.view];
    CGPoint velocity = [gesture velocityInView:gesture.view];
    GUI_LOG("home-bar pan ended delta=%.1f,%.1f velocity=%.1f,%.1f", delta.x, delta.y, velocity.x, velocity.y);
    if (delta.y < -22.0 || velocity.y < -120.0) KGGuestUIReturnHome();
}
@end

@interface KGAppSwitcherTarget : NSObject
@end

// Attach a bottom-edge recognizer to the guest as well as the overlay: UIKit may
// deliver the initial touch to the guest window rather than the narrow overlay.
static void KGInstallGuestHomeGestures(UIWindow *window) {
    if (!window) return;
    for (UIGestureRecognizer *existing in window.gestureRecognizers) {
        if ([existing.name isEqualToString:@"KGGuestHomeEdge"]) return;
    }
    UIScreenEdgePanGestureRecognizer *edge = [[UIScreenEdgePanGestureRecognizer alloc]
        initWithTarget:KGHomeBarTarget.class action:@selector(homeSwipe:)];
    edge.name = @"KGGuestHomeEdge";
    edge.edges = UIRectEdgeBottom;
    [window addGestureRecognizer:edge];
    GUI_LOG("guest bottom-edge home gesture installed");
}
@implementation KGAppSwitcherTarget
+ (void)dismissSwitcher:(id)sender { (void)sender; KGHideAppSwitcher(); }
+ (void)selectCard:(id)sender {
    (void)sender;
    KGHideAppSwitcher();
    if (!g_guestWindow) return;
    g_guestBackgrounded = NO;
    if (g_homeWindow) g_homeWindow.hidden = NO;
    KGAnimateGuestIn(g_hostScene, g_launchIconView);
}
+ (void)closeCard:(id)sender {
    (void)sender;
    if (g_guestWindow) { g_guestWindow.hidden = YES; g_guestBackgrounded = YES; }
    if (g_homeWindow) [g_homeWindow makeKeyAndVisible];
    KGHideAppSwitcher();
    GUI_LOG("switcher: guest moved to the background");
}
@end

// Public: install the home bar / switcher strip as soon as the host home exists, so the switcher
// is reachable from the home screen too.
static void KGGuestUIShowAppSwitcher(void);
static void KGInstallGuestSignalObserver(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        int homeToken = 0, switcherToken = 0;
        notify_register_dispatch("jp.amania.kagura.guest.returnHome", &homeToken, dispatch_get_main_queue(), ^(int token) {
            GUI_LOG("appex signal: return home");
            [[KGGuestHost shared] returnHomeFromGuest];
        });
        notify_register_dispatch("jp.amania.kagura.guest.showSwitcher", &switcherToken, dispatch_get_main_queue(), ^(int token) {
            GUI_LOG("appex signal: show switcher");
            [[KGGuestHost shared] returnHomeFromGuest];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                KGGuestUIShowAppSwitcher();
            });
        });
        GUI_LOG("appex signal: observers installed");
    });
}

void KGGuestUIInstallHomeBar(UIWindowScene *scene) {
    KGInstallGuestSignalObserver();
    if (scene) g_hostScene = scene;
    KGInstallOverlay(scene);
    extern void KGHomeButtonInstall(UIWindowScene *scene);
    KGHomeButtonInstall(scene);
    if (g_overlayWindow) g_overlayWindow.hidden = NO;
    KGPreparePlaceholderWindow();
    KGPrepareSwitcherWindow();
    KGGuestKeyboardPrepare();
    // Counters used by the P0 hostfield probe; without the observer willShow/didShow stay 0.
    if (KGRGetenv("KAGURA_KEYBOARD_DEBUG") || KGRGetenv("KAGURA_UI_PROBE"))
        KGInstallKeyboardNotificationLogging();
    // P0 probes (hostfield/scenediag) must run even without a guest launch.
    if (KGRGetenv("KAGURA_UI_PROBE")) KGScheduleGuestUIProbe();
}

// Windows created long after launch never render in this host, so the launch placeholder and the
// app switcher are created here (hidden) and only populated/shown later.
static void KGPreparePlaceholderWindow(void) {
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

static void KGPrepareSwitcherWindow(void) {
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

// Host keyboard window: prepared early (windows created after launch may not render in this
// host), shown/hidden by the NewTerm key toolbar tap.
static UIWindow *g_kbdWindow;
static void KGGuestKeyboardPrepare(void) {
    if (g_kbdWindow) return;
    CGSize screen = [UIScreen mainScreen].bounds.size;
    CGFloat height = 280.0;
    UIWindow *w = [[UIWindow alloc] init];
    w.frame = CGRectMake(0, screen.height - height, screen.width, height);
    if (g_hostScene) w.windowScene = g_hostScene;
    w.windowLevel = UIWindowLevelAlert + 30;
    w.backgroundColor = [UIColor colorWithWhite:0.10 alpha:0.97];
    UIViewController *vc = [UIViewController new];
    vc.view = [[UIView alloc] initWithFrame:w.bounds];
    vc.view.backgroundColor = [UIColor colorWithWhite:0.10 alpha:0.97];
    w.rootViewController = vc;
    NSArray<NSArray<NSString *> *> *rows = @[
        @[@"q", @"w", @"e", @"r", @"t", @"y", @"u", @"i", @"o", @"p"],
        @[@"a", @"s", @"d", @"f", @"g", @"h", @"j", @"k", @"l"],
        @[@"⇧", @"z", @"x", @"c", @"v", @"b", @"n", @"m", @"⌫"],
        @[@"Esc", @"←", @"↑", @"↓", @"→", @"Ctrl", @"Tab", @"Hide"],
        @[@"Space", @"⏎"],
    ];
    CGFloat y = 8.0;
    for (NSArray<NSString *> *row in rows) {
        CGFloat gap = 6.0;
        CGFloat kw = (screen.width - gap * (row.count + 1)) / row.count;
        CGFloat x = gap;
        for (NSString *title in row) {
            UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
            b.frame = CGRectMake(x, y, kw, 44.0);
            [b setTitle:title forState:UIControlStateNormal];
            [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
            b.titleLabel.font = [UIFont systemFontOfSize:18.0];
            b.backgroundColor = [UIColor colorWithWhite:0.3 alpha:1.0];
            b.layer.cornerRadius = 6.0;
            [b addTarget:[KGKeyboardTarget class] action:@selector(keyTapped:)
                forControlEvents:UIControlEventTouchUpInside];
            if ([title isEqualToString:@"⌫"]) {
                UILongPressGestureRecognizer *hold = [[UILongPressGestureRecognizer alloc]
                    initWithTarget:[KGKeyboardTarget class] action:@selector(backspaceHeld:)];
                hold.minimumPressDuration = 0.4;
                [b addGestureRecognizer:hold];
            }
            [vc.view addSubview:b];
            x += kw + gap;
        }
        y += 52.0;
    }
    w.hidden = YES;
    g_kbdWindow = w;
    GUI_LOG("guest keyboard: window prepared");
}

// Keep the guest's input line visible when the host keyboard is the active backend. It is a
// separate window (not a UIKit input view), so UIKit will not inset the guest for it; add the
// overlap above the guest's existing bottom safe area explicitly. With the system keyboard
// (the default) UIKit and the guest's own keyboardLayoutGuide handle this.
static void KGGuestKeyboardApplyInset(BOOL shown) {
    if (!g_guestWindow) return;
    UIViewController *root = g_guestWindow.rootViewController;
    if (!root) return;
    CGFloat bottom = 0;
    if (shown) {
        CGFloat height = g_kbdWindow ? CGRectGetHeight(g_kbdWindow.bounds) : 0;
        if (height <= 0) height = 280;
        bottom = MAX(0, height - g_guestWindow.safeAreaInsets.bottom);
    }
    if (root.additionalSafeAreaInsets.bottom != bottom) {
        root.additionalSafeAreaInsets = UIEdgeInsetsMake(0, 0, bottom, 0);
        GUI_LOG("guest keyboard inset %.0f (root=%s)", bottom, class_getName([root class]));
    }
}

static void KGGuestKeyboardToggle(void) {
    KGGuestKeyboardPrepare();
    g_kbdWindow.hidden = !g_kbdWindow.hidden;
    KGGuestKeyboardApplyInset(!g_kbdWindow.hidden);
    GUI_LOG("guest keyboard %s", g_kbdWindow.hidden ? "hidden" : "shown");
}

static void KGGuestKeyboardHide(void) {
    if (g_kbdWindow) g_kbdWindow.hidden = YES;
    KGGuestKeyboardApplyInset(NO);
}

// ---------------------------------------------------------------------------------------------
// Popup (download queue) bar hit testing
//
// LNPopupController places the popup bar from the tab bar's frame. With the iOS 26+ floating tab
// bar the bar ends up underneath it, so the touch goes to the tab bar item drawn below and the
// queue never opens. Tap handling therefore lives on the window: a tap inside the popup bar's
// frame opens the popup and cancels the touch, and every other tap is left alone.
// ---------------------------------------------------------------------------------------------
static UIView *KGFindPopupBarView(UIView *root) {
    if (!root) return nil;
    NSMutableArray *stack = [NSMutableArray arrayWithObject:root];
    int seen = 0;
    while (stack.count && seen < 6000) {
        UIView *v = stack.lastObject;
        [stack removeLastObject];
        seen++;
        const char *name = class_getName(v.class);
        if (name && strstr(name, "LNPopupBar")) return v;
        [stack addObjectsFromArray:v.subviews];
    }
    return nil;
}

static UIView *KGFindViewNamed(UIView *root, const char *needle) {
    if (!root) return nil;
    NSMutableArray *stack = [NSMutableArray arrayWithObject:root];
    int seen = 0;
    while (stack.count && seen < 6000) {
        UIView *v = stack.lastObject;
        [stack removeLastObject];
        seen++;
        const char *name = class_getName(v.class);
        if (name && strstr(name, needle)) return v;
        [stack addObjectsFromArray:v.subviews];
    }
    return nil;
}

// Reports the popup's geometry and what a touch at probe would actually hit, so a popup that is
// drawn but deaf can be told apart from one whose frame never received the tap.
// iOS 26 hosts the popup bar inside the floating tab bar container, which is only as tall as the
// bar and answers hit tests itself, so the open popup (drawn full screen out of that container) is
// never hit and taps land on an empty shadow view. Both the container and the full screen ancestor
// share the window's coordinate space, so the popup views can be moved to the ancestor without
// touching a single frame.
static BOOL KGPopupInsideTabBarContainer(UIView *content) {
    for (UIView *v = content.superview; v; v = v.superview) {
        const char *name = class_getName(v.class);
        if (name && strstr(name, "_UITabBarContainer")) return YES;
    }
    return NO;
}

static void KGReparentPopupContent(UIWindow *w) {
    UIView *content = KGFindViewNamed(w, "LNPopupContentView");
    if (!content || !content.superview) return;
    if (!KGPopupInsideTabBarContainer(content)) return;
    UIView *dest = nil;
    for (UIView *v = content.superview; v; v = v.superview) {
        const char *name = class_getName(v.class);
        if (name && strstr(name, "_UITabBarContainer")) continue;
        if (CGRectEqualToRect([v convertRect:v.bounds toView:w], w.bounds)) { dest = v; break; }
    }
    if (!dest) return;
    UIView *bar = KGFindPopupBarView(w);
    CGRect contentFrame = content.frame;
    CGRect barFrame = bar ? bar.frame : CGRectZero;
    [content removeFromSuperview];
    [dest addSubview:content];
    content.frame = contentFrame;
    if (bar) {
        [bar removeFromSuperview];
        [dest insertSubview:bar aboveSubview:content];
        bar.frame = barFrame;
    }
    GUI_LOG("popup: reparented into %s content=%.0f,%.0f,%.0f,%.0f bar=%.0f,%.0f",
            class_getName(dest.class), contentFrame.origin.x, contentFrame.origin.y,
            contentFrame.size.width, contentFrame.size.height, barFrame.origin.x, barFrame.origin.y);
}

// Puts the popup content back directly under its bar and makes it interactive. A popup that is
// painted but deaf is one whose content lost its place in the container's subview order or had
// interaction switched off, so both are asserted rather than relying on the library's bookkeeping.
static void KGRepairPopup(void) {
    UIWindow *w = g_guestWindow;
    if (!w) return;
    UIView *bar = KGFindPopupBarView(w);
    UIView *content = KGFindViewNamed(w, "LNPopupContentView");
    if (!content) {
        GUI_LOG("popup: repair skipped (no popup content in the guest)");
        return;
    }
    if (content.superview) {
        if (bar && bar.superview == content.superview)
            [content.superview insertSubview:content belowSubview:bar];
        else
            [content.superview bringSubviewToFront:content];
    }
    BOOL wasOff = NO;
    for (UIView *v = content; v; v = v.superview) {
        if (!v.userInteractionEnabled) { wasOff = YES; v.userInteractionEnabled = YES; }
    }
    NSUInteger ci = content.superview ? [content.superview.subviews indexOfObject:content] : NSNotFound;
    NSUInteger bi = (bar && bar.superview == content.superview) ? [content.superview.subviews indexOfObject:bar] : NSNotFound;
    KGReparentPopupContent(w);
    GUI_LOG("popup: repair content=%s frame=%.0f,%.0f,%.0f,%.0f order=%ld bar=%ld interactionWasOff=%d",
            class_getName(content.class), content.frame.origin.x, content.frame.origin.y,
            content.frame.size.width, content.frame.size.height, (long)ci, (long)bi, (int)wasOff);
}

static void KGPopupDiagnose(CGPoint probe) {
    UIWindow *w = g_guestWindow;
    if (!w) return;
    UIView *bar = KGFindPopupBarView(w);
    UIView *content = KGFindViewNamed(w, "LNPopupContentView");
    GUI_LOG("popupdiag: window=%.0fx%.0f bar=%p frame=%.0f,%.0f,%.0f,%.0f hidden=%d",
            w.bounds.size.width, w.bounds.size.height, bar,
            bar ? bar.frame.origin.x : -1, bar ? bar.frame.origin.y : -1,
            bar ? bar.frame.size.width : -1, bar ? bar.frame.size.height : -1, bar ? (int)bar.hidden : -1);
    if (content) {
        GUI_LOG("popupdiag: content %s frame=%.0f,%.0f,%.0f,%.0f bounds=%.0fx%.0f clip=%d ui=%d super=%s",
                class_getName(content.class),
                content.frame.origin.x, content.frame.origin.y, content.frame.size.width, content.frame.size.height,
                content.bounds.size.width, content.bounds.size.height,
                (int)content.clipsToBounds, (int)content.userInteractionEnabled,
                content.superview ? class_getName(content.superview.class) : "nil");
        int i = 0;
        for (UIView *v = content.superview; v && i < 8; v = v.superview, i++)
            GUI_LOG("popupdiag:   up[%d] %s frame=%.0f,%.0f,%.0f,%.0f hidden=%d clip=%d ui=%d",
                    i, class_getName(v.class), v.frame.origin.x, v.frame.origin.y,
                    v.frame.size.width, v.frame.size.height, (int)v.hidden,
                    (int)v.clipsToBounds, (int)v.userInteractionEnabled);
        i = 0;
        for (UIView *v in content.subviews)
            GUI_LOG("popupdiag:   sub[%d] %s frame=%.0f,%.0f,%.0f,%.0f hidden=%d alpha=%.2f clip=%d ui=%d",
                    i++, class_getName(v.class), v.frame.origin.x, v.frame.origin.y,
                    v.frame.size.width, v.frame.size.height, (int)v.hidden, (double)v.alpha,
                    (int)v.clipsToBounds, (int)v.userInteractionEnabled);
    }
    if (bar && bar.superview) {
        UIView *parent = bar.superview;
        NSArray *subs = parent.subviews;
        GUI_LOG("popupdiag: parent %s frame=%.0f,%.0f,%.0f,%.0f children=%lu",
                class_getName(parent.class), parent.frame.origin.x, parent.frame.origin.y,
                parent.frame.size.width, parent.frame.size.height, (unsigned long)subs.count);
        NSInteger idx = (NSInteger)subs.count - 1;
        for (int shown = 0; idx >= 0 && shown < 12; idx--, shown++) {
            UIView *v = subs[(NSUInteger)idx];
            GUI_LOG("popupdiag:   z[%ld] %s frame=%.0f,%.0f,%.0f,%.0f hidden=%d alpha=%.2f ui=%d",
                    (long)idx, class_getName(v.class), v.frame.origin.x, v.frame.origin.y,
                    v.frame.size.width, v.frame.size.height, (int)v.hidden, (double)v.alpha,
                    (int)v.userInteractionEnabled);
            int k = 0;
            for (UIView *c in v.subviews) {
                if (k++ >= 4) break;
                GUI_LOG("popupdiag:       z[%ld].sub[%d] %s frame=%.0f,%.0f,%.0f,%.0f hidden=%d ui=%d",
                        (long)idx, k - 1, class_getName(c.class), c.frame.origin.x, c.frame.origin.y,
                        c.frame.size.width, c.frame.size.height, (int)c.hidden, (int)c.userInteractionEnabled);
            }
        }
    }
    if (content && content.superview) {
        NSUInteger ci = [content.superview.subviews indexOfObject:content];
        NSUInteger bi = bar && bar.superview == content.superview ? [content.superview.subviews indexOfObject:bar] : NSNotFound;
        GUI_LOG("popupdiag: order content=%ld bar=%ld total=%lu", (long)ci, (long)bi,
                (unsigned long)content.superview.subviews.count);
    }
    {
        UIView *table = KGFindViewNamed(w, "EditableTableView");
        GUI_LOG("popupdiag: queue table=%p", table);
        int i = 0;
        for (UIView *v = table; v && i < 12; v = v.superview, i++)
            GUI_LOG("popupdiag:   table-up[%d] %s frame=%.0f,%.0f,%.0f,%.0f hidden=%d alpha=%.2f ui=%d",
                    i, class_getName(v.class), v.frame.origin.x, v.frame.origin.y,
                    v.frame.size.width, v.frame.size.height, (int)v.hidden, (double)v.alpha,
                    (int)v.userInteractionEnabled);
        NSArray *ws = w.subviews;
        GUI_LOG("popupdiag: window children=%lu", (unsigned long)ws.count);
        for (NSInteger k = (NSInteger)ws.count - 1; k >= 0; k--) {
            UIView *v = ws[(NSUInteger)k];
            GUI_LOG("popupdiag:   w[%ld] %s frame=%.0f,%.0f,%.0f,%.0f ui=%d",
                    (long)k, class_getName(v.class), v.frame.origin.x, v.frame.origin.y,
                    v.frame.size.width, v.frame.size.height, (int)v.userInteractionEnabled);
            int j = 0;
            for (UIView *c in v.subviews) {
                if (j++ >= 6) break;
                GUI_LOG("popupdiag:      w[%ld].sub[%d] %s frame=%.0f,%.0f,%.0f,%.0f ui=%d",
                        (long)k, j - 1, class_getName(c.class), c.frame.origin.x, c.frame.origin.y,
                        c.frame.size.width, c.frame.size.height, (int)c.userInteractionEnabled);
            }
        }
    }
    UIViewController *vc = g_guestWindow.rootViewController;
    for (int i = 0; vc && i < 6; i++, vc = vc.presentedViewController)
        GUI_LOG("popupdiag: vc[%d] %s frame=%.0f,%.0f,%.0f,%.0f",
                i, class_getName(vc.class), vc.view.frame.origin.x, vc.view.frame.origin.y,
                vc.view.frame.size.width, vc.view.frame.size.height);
    UIView *hit = [w hitTest:probe withEvent:nil];
    GUI_LOG("popupdiag: hitTest(%.0f,%.0f)=%s", probe.x, probe.y, hit ? class_getName(hit.class) : "nil");
    UIView *close = [w hitTest:CGPointMake(195, 40) withEvent:nil];
    GUI_LOG("popupdiag: hitTest(195,40)=%s", close ? class_getName(close.class) : "nil");
    int i = 0;
    for (UIView *v = hit; v && i < 10; v = v.superview, i++)
        GUI_LOG("popupdiag:   hit-up[%d] %s frame=%.0f,%.0f,%.0f,%.0f ui=%d",
                i, class_getName(v.class), v.frame.origin.x, v.frame.origin.y,
                v.frame.size.width, v.frame.size.height, (int)v.userInteractionEnabled);
}

@interface KGPopupTapTarget : NSObject <UIGestureRecognizerDelegate>
@end

@implementation KGPopupTapTarget

- (UIView *)popupBarFor:(UIGestureRecognizer *)g {
    UIWindow *search = g_guestWindow ?: g.view.window;
    return KGFindPopupBarView(search);
}

- (CGRect)popupBarFrameIn:(UIView *)view bar:(UIView *)bar {
    return [view convertRect:[bar convertRect:bar.bounds toView:nil] fromView:bar.window];
}

- (BOOL)gestureRecognizerShouldBegin:(UIGestureRecognizer *)g {
    UIView *bar = [self popupBarFor:g];
    if (!bar || bar.hidden || bar.alpha < 0.05 || bar.window.hidden) return NO;
    CGRect r = [self popupBarFrameIn:g.view bar:bar];
    CGPoint p = [g locationInView:g.view];
    if (!CGRectContainsPoint(r, p)) return NO;
    GUI_LOG("popup: tap inside bar frame=%.0f,%.0f,%.0f,%.0f interaction=%d",
            r.origin.x, r.origin.y, r.size.width, r.size.height, (int)bar.userInteractionEnabled);
    return YES;
}

- (void)tap:(UITapGestureRecognizer *)g {
    UIWindow *search = g_guestWindow ?: g.view.window;
    id root = search.rootViewController;
    SEL openPopup = NSSelectorFromString(@"openPopupAnimated:completion:");
    if (root && [root respondsToSelector:openPopup]) {
        ((void (*)(id, SEL, BOOL, id))objc_msgSend)(root, openPopup, YES, nil);
        GUI_LOG("popup: openPopupAnimated on %s", class_getName([root class]));
        if (KGRGetenv("KAGURA_POPUP_DUMP")) {
            CGPoint probe = [g locationInView:g.view];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                KGRepairPopup();
                KGPopupDiagnose(probe);
            });
        } else {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ KGRepairPopup(); });
        }
    } else {
        GUI_LOG("popup: %s does not respond to openPopupAnimated:",
                root ? class_getName([root class]) : "nil");
    }
}

@end

// ---------------------------------------------------------------------------------------------
// Scroll edge effect hit testing
//
// iOS 26/27 places a ScrollEdgeEffectView (the scroll-edge fade) inside scrolling containers. In a
// hosted guest it wins hit testing over the content it covers, so taps on lists - including the
// download queue - never reach a cell or button. The layer is purely visual, so it is switched off
// the first time it claims a touch and the hit is recomputed.
// ---------------------------------------------------------------------------------------------
static IMP o_window_hitTest;
// The popup content is inserted into iOS 26's floating tab bar container, which is only as tall as
// the bar. Its drawing escapes that container (nothing clips) but hit testing does not, so a touch
// anywhere above the tab bar falls through to the page underneath. Feed those touches to the popup
// content directly while the popup is open.
static UIView *KGPopupOpenContent(UIWindow *w) {
    UIView *content = KGFindViewNamed(w, "LNPopupContentView");
    if (!content || content.hidden || content.alpha < 0.05) return nil;
    UIView *bar = KGFindPopupBarView(w);
    BOOL barOffscreen = NO;
    if (bar) {
        CGRect br = [bar convertRect:bar.bounds toView:w];
        barOffscreen = br.origin.y + br.size.height <= 0.5;
    }
    if (!content.accessibilityViewIsModal && !barOffscreen) return nil;
    return content;
}

__attribute__((unused)) static UIView *KGPopupHitForWindow(UIWindow *w, CGPoint point, UIEvent *event) {
    UIView *content = KGPopupOpenContent(w);
    if (!content) return nil;
    CGRect r = [content convertRect:content.bounds toView:w];
    if (!CGRectContainsPoint(r, point)) return nil;

    // In the iOS 26 container the visible list is not inside LNPopupContentView - that view only
    // carries the background effect - but sits next to it as a full screen sibling. Walk those
    // siblings from the top down, skipping the popup bar and the tab bar, and hit test each.
    UIView *host = content.superview;
    if (host) {
        NSArray *subs = host.subviews;
        for (NSInteger i = (NSInteger)subs.count - 1; i >= 0; i--) {
            UIView *v = subs[(NSUInteger)i];
            if (v == content) continue;
            const char *nm = class_getName(v.class);
            if (nm && (strstr(nm, "LNPopupBar") || strstr(nm, "TabBar"))) continue;
            if (v.hidden || v.alpha < 0.05 || !v.userInteractionEnabled) continue;
            if (!CGRectContainsPoint([v convertRect:v.bounds toView:w], point)) continue;
            UIView *hit = [v hitTest:[v convertPoint:point fromView:w] withEvent:event];
            if (hit) return hit;
        }
    }
    CGPoint local = [content convertPoint:point fromView:w];
    UIView *hit = [content hitTest:local withEvent:event];
    return hit ?: content;
}

static UIView *h_window_hitTest(UIWindow *self, SEL _cmd, CGPoint point, UIEvent *event) {
    UIView *hit = ((UIView *(*)(id, SEL, CGPoint, UIEvent *))o_window_hitTest)(self, _cmd, point, event);
    if (self != g_guestWindow) return hit;
    {
        // Self healing: the first touch after the popup opens also moves it out of the tab bar
        // container, so the touch that triggers the move lands where the user aimed it.
        UIView *content = KGPopupOpenContent(self);
        if (content && KGPopupInsideTabBarContainer(content)) {
            KGReparentPopupContent(self);
            return ((UIView *(*)(id, SEL, CGPoint, UIEvent *))o_window_hitTest)(self, _cmd, point, event);
        }
    }
    if (!hit) return hit;
    const char *name = class_getName(hit.class);
    if (!name || !strstr(name, "ScrollEdgeEffectView")) return hit;
    static int logged = 0;
    if (logged < 5) {
        logged++;
        GUI_LOG("scrolledge: %s claimed touch at %.0f,%.0f; disabling its interaction", name, point.x, point.y);
    }
    hit.userInteractionEnabled = NO;
    UIView *again = ((UIView *(*)(id, SEL, CGPoint, UIEvent *))o_window_hitTest)(self, _cmd, point, event);
    if (logged <= 5)
        GUI_LOG("scrolledge: recomputed hit=%s", again ? class_getName(again.class) : "nil");
    return again;
}

static void KGInstallScrollEdgeFix(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method inherited = class_getInstanceMethod([UIView class], @selector(hitTest:withEvent:));
        if (!inherited) return;
        o_window_hitTest = method_getImplementation(inherited);
        if (!class_addMethod([UIWindow class], @selector(hitTest:withEvent:),
                             (IMP)h_window_hitTest, method_getTypeEncoding(inherited))) {
            Method own = class_getInstanceMethod([UIWindow class], @selector(hitTest:withEvent:));
            o_window_hitTest = method_getImplementation(own);
            method_setImplementation(own, (IMP)h_window_hitTest);
        }
        GUI_LOG("scrolledge: window hitTest hook installed");
    });
}

static void KGInstallPopupTapFix(UIWindow *window) {
    KGInstallScrollEdgeFix();
    if (!window) return;
    static const void *kTarget = &kTarget;
    if (objc_getAssociatedObject(window, kTarget)) return;
    KGPopupTapTarget *target = [KGPopupTapTarget new];
    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:target action:@selector(tap:)];
    tap.delegate = target;
    tap.cancelsTouchesInView = YES;
    [window addGestureRecognizer:tap];
    objc_setAssociatedObject(window, kTarget, target, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    GUI_LOG("popup: tap fix installed on window=%p", window);
}

static void KGInstallOverlay(UIWindowScene *scene) {
    if (g_overlayWindow) return;
    // The hit area is the home-indicator strip itself: full width, 34pt tall, entirely below the
    // guest's own tab bar (whose bottom edge is the 34pt safe-area inset), so it is easy to hit
    // without stealing taps from the guest UI. KAGURA_BAR_DEBUG=1 tints it for inspection.
    CGSize screen = [UIScreen mainScreen].bounds.size;
    CGFloat hitW = screen.width;
    CGFloat hitH = 40.0;
    BOOL debugTint = KGRGetenv("KAGURA_BAR_DEBUG") != NULL;
    UIWindow *w = [[UIWindow alloc] init];
    // Keep this invisible hit strip above the Dock. The Dock itself occupies the
    // bottom ~108pt; an overlay there would steal taps from the app icons. The
    // third home control (切替) is the primary App Switcher affordance.
    w.frame = CGRectMake(0, screen.height - hitH - 140.0, hitW, hitH);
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
    UITapGestureRecognizer *singleTap = [[UITapGestureRecognizer alloc] initWithTarget:[KGHomeBarTarget class] action:@selector(tap:)];
    UITapGestureRecognizer *doubleTap = [[UITapGestureRecognizer alloc] initWithTarget:[KGHomeBarTarget class] action:@selector(doubleTap:)];
    doubleTap.numberOfTapsRequired = 2;
    [singleTap requireGestureRecognizerToFail:doubleTap];
    [vc.view addGestureRecognizer:singleTap];
    [vc.view addGestureRecognizer:doubleTap];
    UIPanGestureRecognizer *homeSwipe = [[UIPanGestureRecognizer alloc] initWithTarget:[KGHomeBarTarget class]
                                                                                action:@selector(homeSwipe:)];
    homeSwipe.minimumNumberOfTouches = 1;
    homeSwipe.maximumNumberOfTouches = 1;
    [vc.view addGestureRecognizer:homeSwipe];

    UIView *bar = [[UIView alloc] initWithFrame:CGRectMake((hitW - 140.0) / 2.0, hitH - 8.0, 140.0, 6.0)];
    bar.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.5];
    bar.layer.cornerRadius = 3.0;
    bar.userInteractionEnabled = NO;
    bar.hidden = !debugTint;
    [vc.view addSubview:bar];

    KGInstallPopupTapFix(w);
    g_overlayWindow = w;
    GUI_LOG("overlay: installed window=%p level=%g frame=%.0f,%.0f,%.0f,%.0f bar=%.0f,%.0f debugTint=%d",
            w, (double)w.windowLevel, w.frame.origin.x, w.frame.origin.y, w.frame.size.width, w.frame.size.height,
            bar.frame.origin.x, bar.frame.origin.y, (int)debugTint);
}

// ---------------------------------------------------------------------------------------------
// Show / hide
// ---------------------------------------------------------------------------------------------
void KGGuestUISetHomeWindow(UIWindow *window) {
    g_homeWindow = window;
}

BOOL KGGuestUIIsRunning(void) {
    return g_guestWindow != nil;
}

static void KGShowSwitchRestartAlert(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *presenter = nil;
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (![scene isKindOfClass:UIWindowScene.class]) continue;
            for (UIWindow *window in ((UIWindowScene *)scene).windows)
                if (window.rootViewController && !window.hidden) { presenter = window.rootViewController; break; }
            if (presenter) break;
        }
        if (!presenter) presenter = UIApplication.sharedApplication.keyWindow.rootViewController;
        if (!presenter) return;
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Restart required"
            message:@"Another guest is already loaded in this process. Restart KAGURA to switch apps safely."
            preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        [presenter presentViewController:alert animated:YES completion:nil];
    });
}

// ---------------------------------------------------------------------------------------------
// Stock-like open/close animation
//
// The guest window is zoomed from (and back into) the tapped icon's frame, with the icon's corner
// radius morphing into the screen corners, while the icon itself fades out (open) or bounces back
// (close) — the same shape of transition SpringBoard uses. `KAGURA_ANIM_SLOW=1` stretches the
// durations so the transition can be captured mid-flight.
// ---------------------------------------------------------------------------------------------
static double KGAnimScale(void) { return KGRGetenv("KAGURA_ANIM_SLOW") ? 6.0 : 1.0; }
static CGFloat KGIconCornerRadius(UIView *iconView) {
    CGFloat side = MIN(iconView.bounds.size.width, iconView.bounds.size.height);
    return side > 1 ? side * 0.2237 : 0;
}

// Frame of the tapped icon in the guest window's coordinate space (both windows are full screen in
// the same scene, so the conversion is exact).
static BOOL KGIconFrameInWindow(UIView *iconView, UIWindow *window, CGRect *outFrame) {
    if (!iconView || !iconView.window || !window) return NO;
    CGRect frame = [iconView convertRect:iconView.bounds toView:window];
    if (frame.size.width < 2 || frame.size.height < 2) return NO;
    *outFrame = frame;
    return YES;
}

static void KGAnimateGuestIn(UIWindowScene *scene, UIView *iconView) {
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
    BOOL haveIcon = KGIconFrameInWindow(iconView, g, &iconFrame);
    CGFloat startScaleX = haveIcon ? iconFrame.size.width / screen.width : 0.92;
    CGFloat startScaleY = haveIcon ? iconFrame.size.height / screen.height : 0.92;
    CGPoint startCenter = haveIcon ? CGPointMake(CGRectGetMidX(iconFrame), CGRectGetMidY(iconFrame)) : targetCenter;
    CGFloat startRadius = haveIcon ? KGIconCornerRadius(iconView) : 0;

    if (content) {
        content.layer.masksToBounds = YES;
        content.layer.cornerCurve = kCACornerCurveContinuous;
        content.layer.cornerRadius = startRadius;
        content.transform = CGAffineTransformMakeScale(startScaleX, startScaleY);
        content.center = startCenter;
    }

    g_launchIconView = iconView;
    double dur = 0.5 * KGAnimScale();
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
    g_guestStarting = NO;
    g_guestBackgrounded = NO;
}

void KGGuestUIShow(UIWindowScene *scene) {
    KGAnimateGuestIn(scene, nil);
}

static void KGGuestUIReturnHome(void) {
    UIWindow *g = g_guestWindow;
    if (!g) return;
    CGSize screen = [UIScreen mainScreen].bounds.size;
    g_guestVisible = NO;
    g_guestBackgrounded = YES;
    [g endEditing:YES];
    KGGuestKeyboardHide();
    if (g_homeWindow) {
        g_homeWindow.hidden = NO;
        [g_homeWindow makeKeyAndVisible];
    }

    UIView *content = g.rootViewController.view;
    UIView *iconView = g_launchIconView;
    CGRect iconFrame = CGRectZero;
    BOOL haveIcon = KGIconFrameInWindow(iconView, g, &iconFrame);
    CGFloat endScaleX = haveIcon ? iconFrame.size.width / screen.width : 0.92;
    CGFloat endScaleY = haveIcon ? iconFrame.size.height / screen.height : 0.92;
    CGPoint endCenter = haveIcon ? CGPointMake(CGRectGetMidX(iconFrame), CGRectGetMidY(iconFrame))
                                 : CGPointMake(screen.width / 2.0, screen.height / 2.0);
    CGFloat endRadius = haveIcon ? KGIconCornerRadius(iconView) : 0;

    if (content) {
        content.layer.masksToBounds = YES;
        content.layer.cornerCurve = kCACornerCurveContinuous;
    }
    double dur = 0.34 * KGAnimScale();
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
            [UIView animateWithDuration:0.28 * KGAnimScale() delay:0 usingSpringWithDamping:0.55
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
static Class KGFindGuestDelegateClass(NSBundle *appBundle) {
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
// aborts so the reason is visible in kagura.log.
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
static void KGInstallGuestSafetyHooks(void) {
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
int KGGuestUIDriverStart(NSBundle *appBundle, NSString *appName) {
    @autoreleasepool {
        g_guestStarting = YES;
        g_guestExecutablePath = appBundle.executablePath;
        if (!KGRGetenv("KAGURA_UI_BASELINE")) {
            g_suppressGuestTransitions = KGShouldSuppressGuestTransitions(appBundle);
            GUI_LOG("driver: guest transitions %s (bundle=%s)",
                    g_suppressGuestTransitions ? "without animations" : "animated",
                    appBundle.bundleIdentifier.UTF8String ?: "-");
            KGInstallGuestSceneActivationHook();
            KGInstallGuestTransitionHooks();
        }
        if (KGRGetenv("KAGURA_KEYBOARD_DEBUG") || KGRGetenv("KAGURA_UI_PROBE"))
            KGInstallKeyboardNotificationLogging();
        KGInstallFBUpdatePatch();
        KGInstallKeyboardSceneDelegate();
        KGInstallNoSystemKeyboardHook();
        KGInstallGuestFieldFocusHook();
        UIApplication *app = [UIApplication sharedApplication];
        UIWindowScene *scene = nil;
        for (UIScene *s in app.connectedScenes) {
            if ([s isKindOfClass:[UIWindowScene class]]) { scene = (UIWindowScene *)s; break; }
        }
        g_hostScene = scene;
        if (!KGRGetenv("KAGURA_UI_BASELINE")) KGInstallGuestActivationHooks(scene);
        GUI_LOG("driver: start app=%s bundle=%s scene=%p windows=%lu appClass=%s sceneClass=%s",
                appName.UTF8String ?: "-", appBundle.bundlePath.UTF8String ?: "-", scene,
                (unsigned long)app.windows.count,
                class_getName([app class]), scene ? class_getName([scene class]) : "-");

        // Pre-launch wedge watch: if a guest delegate blocks inside its launch callbacks we
        // never reach the post-launch KAGURA_THREAD_DUMP scheduler, so arm one here too.
        if (KGRGetenv("KAGURA_THREAD_DUMP")) {
            extern void dump_threads_pc(void);
            double hw[] = {10, 18, 26, 36};
            for (unsigned hi = 0; hi < sizeof(hw) / sizeof(hw[0]); hi++) {
                double t = hw[hi];
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                               dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                    GUI_LOG("thread-dump(pre-launch) t=%.0f", t);
                    dump_threads_pc();
                });
            }
        }

        Class delegateClass = KGFindGuestDelegateClass(appBundle);
        if (!delegateClass) {
            GUI_LOG("driver: no UIApplicationDelegate found in the guest image");
            return -1;
        }
        // Repair the exec-bridge hooks on the guest image before any of its code runs.
        // Scene-driven guests (NewTerm) got this in the willConnect path; legacy app-delegate
        // guests (Sileo) never did, so their dispatch_source_create/waitpid/exit stayed native.
        {
            extern void KGExecBridgeRebindGuestImage(void *anyAddrInGuest);
            extern void KGExecBridgeRebindAllNow(void);
            extern void KGExecBridgeInstallCrashHandlers(void);
            KGExecBridgeRebindGuestImage((__bridge void *)delegateClass);
            KGExecBridgeRebindAllNow();
            KGExecBridgeInstallCrashHandlers();
        }

        id delegate = [[delegateClass alloc] init];
        if (!delegate) {
            GUI_LOG("driver: delegate alloc/init failed");
            return -2;
        }
        // Make the guest's delegate visible to the guest before its storyboard/view
        // controllers load. Some apps (AltStore) read UIApplication.delegate.window while
        // the storyboard is being instantiated, before didFinishLaunching runs.
        g_guestDelegate = delegate;
        KGInstallGuestDelegateGetter();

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
            // Scene-manifest guest (NewTerm 3 et al.): the app delegate never builds a window —
            // the scene delegate does, in scene(_:willConnectTo:options:). Drive it manually on
            // the host's window scene; the delegate then creates a window owned by that scene and
            // we adopt it as the guest window.
            NSDictionary *manifest = appBundle.infoDictionary[@"UIApplicationSceneManifest"];
            NSArray *roleApps = manifest[@"UISceneConfigurations"][@"UIWindowSceneSessionRoleApplication"];
            if (scene && roleApps.count && KGRGetenv("KAGURA_NO_SCENE_DRIVE")) {
                GUI_LOG("driver: scene driving disabled by env (bisect)");
            }
            if (scene && roleApps.count && !KGRGetenv("KAGURA_NO_SCENE_DRIVE")) {
                NSDictionary *cfg = roleApps[0];
                NSString *sdName = cfg[@"UISceneDelegateClassName"];
                GUI_LOG("driver: scene manifest delegate=%s", sdName.UTF8String ?: "(nil)");
                if (sdName.length) {
                    // Manifest names look like "NewTerm.TerminalSceneDelegate"; NSClassFromString
                    // also accepts the bare Swift class name.
                    Class sdcls = NSClassFromString(sdName);
                    if (!sdcls) sdcls = NSClassFromString(sdName.stringByDeletingPathExtension);
                    if (!sdcls) {
                        NSUInteger dot = [sdName rangeOfString:@"."].location;
                        if (dot != NSNotFound) sdcls = NSClassFromString([sdName substringFromIndex:dot + 1]);
                    }
                    if (sdcls) {
                        id sdel = [[sdcls alloc] init];
                        SEL willConnect = NSSelectorFromString(@"scene:willConnectToSession:options:");
                        if (KGRGetenv("KAGURA_SCENE_BG")) {
                            // Background-drive attempt (kept: main survives; guest may throw
                            // "Call must be made on main thread"—diagnostic value).
                            GUI_LOG("driver: background-driving scene delegate %s", class_getName(sdcls));
                            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                                KGInstallMakeKeyHook();
                                g_sbhSuppressMakeKey = YES;
                                @try {
                                    ((void (*)(id, SEL, id, id, id))objc_msgSend)(sdel, willConnect, scene, nil, nil);
                                    GUI_LOG("driver(bg): scene willConnect finished");
                                } @catch (NSException *e) {
                                    GUI_LOG("driver(bg): willConnect threw %s", e.reason.UTF8String);
                                } @finally {
                                    g_sbhSuppressMakeKey = NO;
                                }
                                dispatch_async(dispatch_get_main_queue(), ^{
                                    id swinRaw = [sdel valueForKey:@"window"];
                                    if ([swinRaw isKindOfClass:[UIWindow class]]) {
                                        UIWindow *swin = swinRaw;
                                        g_guestSceneDelegate = sdel;
                                        if (!swin.windowScene) swin.windowScene = scene;
                                        swin.windowLevel = UIWindowLevelNormal + 100;
                                        GUI_LOG("driver(bg): adopted window %p root=%s", swin,
                                                swin.rootViewController ? class_getName([swin.rootViewController class]) : "(nil)");
                                        g_guestWindow = swin;
                                        KGInstallPopupTapFix(swin);
                                        KGAnimateGuestIn(scene, g_launchIconView);
                                    } else {
                                        GUI_LOG("driver(bg): delegate produced no window (%s)",
                                                swinRaw ? NSStringFromClass([swinRaw class]).UTF8String : "(nil)");
                                    }
                                });
                            });
                        } else if (sdel && [sdel respondsToSelector:willConnect]) {
                            // Repair/probe the spawn-hook rebinds on the guest image right
                            // before its code can spawn anything (NewTerm's shell).
                            extern void KGExecBridgeRebindGuestImage(void *anyAddrInGuest);
                            KGExecBridgeRebindGuestImage((__bridge void *)sdcls);
                            // Mark the guest scene before willConnect so UIApplication scene
                            // capability queries are answered for the in-process single scene.
                            g_guestSceneDelegate = sdel;
                            KGInstallMakeKeyHook();
                            if (KGRGetenv("KAGURA_SCENE_TRACE")) KGInstallSceneTrace();
                            g_sbhSuppressMakeKey = YES;
                            @try {
                                ((void (*)(id, SEL, id, id, id))objc_msgSend)(sdel, willConnect, scene, nil, nil);
                                GUI_LOG("driver: scene willConnect sent to %s", class_getName(sdcls));
                            } @catch (NSException *e) {
                                GUI_LOG("driver: scene willConnect threw %s", e.reason.UTF8String);
                            } @finally {
                                g_sbhSuppressMakeKey = NO;
                            }
                            id swin = [sdel valueForKey:@"window"];
                            if ([swin isKindOfClass:[UIWindow class]]) {
                                window = swin;
                                g_guestSceneDelegate = sdel;
                                GUI_LOG("driver: adopted scene delegate window %p root=%s", swin,
                                        window.rootViewController ? class_getName([window.rootViewController class]) : "(nil)");
                            } else {
                                GUI_LOG("driver: scene delegate produced no window (window=%s)",
                                        swin ? class_getName([swin class]) : "(nil)");
                            }
                        } else {
                            GUI_LOG("driver: scene delegate lacks scene:willConnectToSession:options:");
                        }
                    } else {
                        GUI_LOG("driver: scene delegate class not found (%s)", sdName.UTF8String);
                    }
                }
            }
        }
        if (!window) {
            GUI_LOG("driver: no storyboard window, creating a bare window");
            window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        }
        if (!window.windowScene && scene) window.windowScene = scene;
        window.windowLevel = UIWindowLevelNormal + 100;   // above the host's SpringBoard replica
        if (!g_guestSceneDelegate) {
            // Legacy guests (Sileo): the app delegate owns the window. Scene-driven guests keep
            // their own delegate's window — repointing it here would fight the scene delegate.
            @try { [delegate setValue:window forKey:@"window"]; }
            @catch (NSException *e) { GUI_LOG("driver: setting delegate.window threw %s", e.reason.UTF8String); }
        }

        g_guestWindow = window;

        KGInstallPopupTapFix(window);
        g_guestDelegate = delegate;
        KGInstallGuestDelegateGetter();
        if (!KGRGetenv("KAGURA_UI_BASELINE")) {
            KGInstallGuestAppDelegateTabHooks(delegateClass);
            KGInstallGuestAppDelegateSettingsHook(delegateClass);
            KGInstallGuestToolbarHooks();
            KGInstallGuestHomeGestures(window);
        }
        KGInstallWindowsOrderHook();
        KGInstallGuestSafetyHooks();

        // UIKit's launch order.
        int exitJumped = setjmp(g_guestExitJmp);
        if (exitJumped == 0) {
        g_guestExitArmed = 1;
        @try {
            if ([delegate respondsToSelector:@selector(application:willFinishLaunchingWithOptions:)]) {
                [delegate application:app willFinishLaunchingWithOptions:@{}];
                GUI_LOG("driver: willFinishLaunching ok");
            }
            if ([delegate respondsToSelector:@selector(application:didFinishLaunchingWithOptions:)]) {
                [delegate application:app didFinishLaunchingWithOptions:@{}];
                GUI_LOG("driver: didFinishLaunchingWithOptions ok");
                // A read-only `window` property may be populated by the guest during
                // launch. The placeholder cannot be assigned to such a delegate.
                if (!g_guestSceneDelegate && [delegate respondsToSelector:@selector(window)]) {
                    id candidate = ((id (*)(id, SEL))objc_msgSend)(delegate, @selector(window));
                    if ([candidate isKindOfClass:UIWindow.class] && candidate != window) {
                        window.hidden = YES;
                        window = candidate;
                        if (!window.windowScene) window.windowScene = scene;
                        window.windowLevel = UIWindowLevelNormal + 100;
                        g_guestWindow = window;
                        KGInstallPopupTapFix(window);
                        GUI_LOG("driver: adopted launch-created window=%p root=%s", window,
                            window.rootViewController ? class_getName([window.rootViewController class]) : "(nil)");
                    }
                }
            }
            // Some apps (including YouTube) construct their scene configuration in
            // the application delegate instead of declaring it in Info.plist.
            // Only synthesize a scene when the guest did not already produce a window/root
            // (YouTube). Apps with a storyboard (AltStore) own their window; asking the host
            // UIApplication for a scene configuration there returned KGShowSceneDelegate and
            // replaced the guest window with the Bootloader.
            if (!g_guestSceneDelegate && scene && !window.rootViewController &&
                [delegate respondsToSelector:@selector(application:configurationForConnectingSceneSession:options:)]) {
                UISceneConnectionOptions *options = ((id (*)(id, SEL))objc_msgSend)(
                    [UISceneConnectionOptions alloc], sel_registerName("init"));
                UISceneConfiguration *configuration = [delegate application:app
                    configurationForConnectingSceneSession:scene.session options:options];
                Class sceneDelegateClass = configuration.delegateClass;
                GUI_LOG("driver: dynamic scene configuration=%s delegate=%s",
                        configuration.name.UTF8String ?: "-",
                        sceneDelegateClass ? class_getName(sceneDelegateClass) : "(nil)");
                id sceneDelegate = sceneDelegateClass ? [[sceneDelegateClass alloc] init] : nil;
                if ([sceneDelegate respondsToSelector:@selector(scene:willConnectToSession:options:)]) {
                    g_guestSceneDelegate = sceneDelegate;
                    [sceneDelegate scene:scene willConnectToSession:scene.session options:options];
                    id candidate = nil;
                    if ([sceneDelegate respondsToSelector:@selector(window)])
                        candidate = ((id (*)(id, SEL))objc_msgSend)(sceneDelegate, @selector(window));
                    if ([candidate isKindOfClass:UIWindow.class]) {
                        window = candidate;
                        if (!window.windowScene) window.windowScene = scene;
                        window.windowLevel = UIWindowLevelNormal + 100;
                        g_guestWindow = window;
                        KGInstallPopupTapFix(window);
                    }
                    if ([sceneDelegate respondsToSelector:@selector(sceneWillEnterForeground:)])
                        [sceneDelegate sceneWillEnterForeground:scene];
                }
            }
            if ([delegate respondsToSelector:@selector(applicationDidFinishLaunching:)]) {
                [delegate applicationDidFinishLaunching:app];
                GUI_LOG("driver: applicationDidFinishLaunching ok");
            }
            if ([delegate respondsToSelector:@selector(applicationDidBecomeActive:)]) {
                [delegate applicationDidBecomeActive:app];
                GUI_LOG("driver: applicationDidBecomeActive ok");
            }
            // Scene delegates drive their own activation (sceneDidBecomeActive:).
            if (g_guestSceneDelegate &&
                [g_guestSceneDelegate respondsToSelector:@selector(sceneDidBecomeActive:)]) {
                [g_guestSceneDelegate sceneDidBecomeActive:scene];
                GUI_LOG("driver: sceneDidBecomeActive ok");
            }
        } @catch (NSException *e) {
            GUI_LOG("driver: launch callback threw %s", e.reason.UTF8String);
        }
        g_guestExitArmed = 0;
        } else {
            GUI_LOG("driver: guest exit(%d) during launch trapped; host kept alive", g_guestExitCode);
        }

        KGInstallSpawnHook();
        KGInstallOverlay(scene);
        KGHideLaunchPlaceholder();
        KGAnimateGuestIn(scene, g_launchIconView);
        KGScheduleAutoSequence();
        if (KGRGetenv("KAGURA_SWITCHER_AT")) {
            // Diagnostic: open the app switcher without a device double-tap.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                KGGuestUIShowAppSwitcher();
            });
        }
        GUI_LOG("driver: guest UI up window=%p root=%s", window,
                window.rootViewController ? class_getName([window.rootViewController class]) : "(nil)");
        if (KGRGetenv("KAGURA_MAIN_QUEUE_WATCH")) KGStartMainQueueWatch();
        // Key-window bookkeeping watch: if the guest window lost key status the event
        // pipeline drops touches silently.
        // DEADLOCK WATCH: if the main thread wedges after the guest load, touches never
        // arrive and main-queue timers never fire; dump every thread's stack from a
        // background worker to see exactly where main is stuck.
        if (KGRGetenv("KAGURA_THREAD_DUMP")) {
            extern void dump_threads_pc(void);
            double hw[] = {12, 20, 32, 44};
            for (unsigned hi = 0; hi < sizeof(hw) / sizeof(hw[0]); hi++) {
                double t = hw[hi];
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                               dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                    GUI_LOG("thread-dump t=%.0f", t);
                    dump_threads_pc();
                });
            }
        }
        KGScheduleAutoTap();
        KGScheduleGuestUIProbe();
    }
    return 0;
}

// ---------------------------------------------------------------------------------------------
// Lifecycle forwarding (host app delegate -> guest delegate)
// ---------------------------------------------------------------------------------------------
static void KGStartMainQueueWatch(void) {
    static dispatch_source_t timer;
    if (timer) return;
    static unsigned long submitted, acknowledged;
    static BOOL dumped;
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:@"main-queue-watch.log"];
    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC),
                              NSEC_PER_SEC, NSEC_PER_SEC / 10);
    dispatch_source_set_event_handler(timer, ^{
        unsigned long sent = __atomic_load_n(&submitted, __ATOMIC_RELAXED);
        unsigned long ack = __atomic_load_n(&acknowledged, __ATOMIC_RELAXED);
        char line[128];
        int length = snprintf(line, sizeof(line), "sent=%lu ack=%lu pending=%lu\n", sent, ack, sent - ack);
        int fd = open(path.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (fd >= 0) { write(fd, line, (size_t)length); close(fd); }
        if (sent - ack >= 3 && !dumped && KGRGetenv("KAGURA_THREAD_DUMP")) {
            dumped = YES;
            extern void dump_threads_pc(void);
            dump_threads_pc();
        }
        // Only one outstanding main-queue probe; count elapsed ticks without enqueueing
        // a backlog while the UI is stalled.
        if (sent == ack) {
            __atomic_add_fetch(&submitted, 1, __ATOMIC_RELAXED);
            dispatch_async(dispatch_get_main_queue(), ^{
                __atomic_store_n(&acknowledged,
                                 __atomic_load_n(&submitted, __ATOMIC_RELAXED), __ATOMIC_RELAXED);
            });
        } else {
            __atomic_add_fetch(&submitted, 1, __ATOMIC_RELAXED);
        }
    });
    dispatch_resume(timer);
}

void KGGuestUIForwardLifecycle(const char *selectorName) {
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
// Evidence capture (KAGURA_GUEST_AUTOSEQ=1)
//
// Everything (home replica + guest) lives in this process, so we can render either window to a PNG
// and drive the full "guest -> home -> guest" round trip without touching the device.
// ---------------------------------------------------------------------------------------------
static void KGCaptureWindow(UIWindow *w, NSString *name) {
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
static UIView *KGFindIconViewForBundleInView(UIView *root, NSString *needle) {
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

static UIView *KGFindIconViewForBundle(NSString *needle) {
    NSMutableArray *roots = [NSMutableArray array];
    if (g_homeWindow) [roots addObject:g_homeWindow];
    if (g_hostScene) [roots addObjectsFromArray:g_hostScene.windows];
    [roots addObjectsFromArray:[UIApplication sharedApplication].windows];
    NSMutableSet *seen = [NSMutableSet set];
    for (UIWindow *w in roots) {
        if (!w || [seen containsObject:w]) continue;
        [seen addObject:w];
        UIView *found = KGFindIconViewForBundleInView(w, needle);
        if (found) return found;
    }
    return nil;
}

// ---------------------------------------------------------------------------------------------
// Synthetic interaction inside the guest UI (driving scene-based guests like NewTerm)
// ---------------------------------------------------------------------------------------------
// Making a window key inside a *manually driven* scene connection used to enter a synchronous
// FrontBoard transaction that never completed while the host advertised the frontboard
// workspace service (the caller and the workspace server were the same main thread). With that
// declaration removed (AppInfo.plist, see the keyboard P0 notes) the transaction completes;
// NewTerm's TerminalSceneDelegate makeKeyAndVisible now succeeds. We still suppress it while
// the guest's scene:willConnectTo: runs and keep KAGURA_NO_KEY as an opt-in escape hatch.
BOOL g_sbhSuppressMakeKey;
static IMP o_windowMakeKey;
static IMP o_windowMakeKeyWindow;
static void h_windowMakeKey(UIWindow *self, SEL _cmd) {
    if (g_sbhSuppressMakeKey) {
        GUI_LOG("makeKeyAndVisible suppressed for %s (bg-drive)", NSStringFromClass(self.class).UTF8String);
        return;
    }
    if (KGRGetenv("KAGURA_NO_KEY") && self == g_guestWindow) {
        // The full makeKeyAndVisible on the guest window enters FrontBoard's synchronous
        // scene transaction and wedges the main thread (proven: BoardServices+0x4609c).
        // KAGURA_GUEST_KEY=1 opts into the key-only variant for keyboard experiments.
        if (KGRGetenv("KAGURA_GUEST_KEY") && o_windowMakeKeyWindow) {
            GUI_LOG("guest makeKeyAndVisible -> makeKeyWindow only");
            ((void (*)(id, SEL))o_windowMakeKeyWindow)(self, sel_registerName("makeKeyWindow"));
            return;
        }
        GUI_LOG("makeKeyAndVisible NO-KEY: skipped for %s root=%s", NSStringFromClass(self.class).UTF8String,
                self.rootViewController ? NSStringFromClass(self.rootViewController.class).UTF8String : "(nil)");
        return;
    }
    if (KGRGetenv("KAGURA_NO_KEY")) {
        GUI_LOG("makeKeyAndVisible NO-KEY: skipped for %s root=%s", NSStringFromClass(self.class).UTF8String,
                self.rootViewController ? NSStringFromClass(self.rootViewController.class).UTF8String : "(nil)");
        return;
    }
    GUI_LOG("enter makeKeyAndVisible win=%p root=%s", self,
            self.rootViewController ? NSStringFromClass(self.rootViewController.class).UTF8String : "(nil)");
    ((void (*)(id, SEL))o_windowMakeKey)(self, _cmd);
    GUI_LOG("exit  makeKeyAndVisible win=%p", self);
}
// Trace-swizzles: pinpoint WHICH call inside the guest's willConnect wedges the main
// thread in the synchronous FrontBoard transaction. The last "enter" log before the
// thread-dump shows main stuck is the culprit.
static IMP o_traceSetWindowScene;
static IMP o_traceSetRootVC;
static IMP o_traceInitFrame;
static void h_traceSetWindowScene(UIWindow *self, SEL _cmd, UIWindowScene *scene) {
    GUI_LOG("enter setWindowScene: win=%p scene=%p", self, scene);
    ((void (*)(id, SEL, id))o_traceSetWindowScene)(self, _cmd, scene);
    GUI_LOG("exit  setWindowScene");
}
static void h_traceSetRootVC(UIWindow *self, SEL _cmd, UIViewController *vc) {
    GUI_LOG("enter setRootViewController: vc=%s", vc ? NSStringFromClass(vc.class).UTF8String : "(nil)");
    ((void (*)(id, SEL, id))o_traceSetRootVC)(self, _cmd, vc);
    GUI_LOG("exit  setRootViewController");
}
static id h_traceInitFrame(UIWindow *self, SEL _cmd, CGRect frame) {
    GUI_LOG("enter initWithFrame: win-frame");
    id r = ((id (*)(id, SEL, CGRect))o_traceInitFrame)(self, _cmd, frame);
    GUI_LOG("exit  initWithFrame: -> %p", r);
    return r;
}
static void KGInstallSceneTrace(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method m1 = class_getInstanceMethod([UIWindow class], @selector(setWindowScene:));
        if (m1) { o_traceSetWindowScene = method_getImplementation(m1);
                  method_setImplementation(m1, (IMP)h_traceSetWindowScene); }
        Method m2 = class_getInstanceMethod([UIWindow class], @selector(setRootViewController:));
        if (m2) { o_traceSetRootVC = method_getImplementation(m2);
                  method_setImplementation(m2, (IMP)h_traceSetRootVC); }
        Method m3 = class_getInstanceMethod([UIWindow class], @selector(initWithFrame:));
        if (m3) { o_traceInitFrame = method_getImplementation(m3);
                  method_setImplementation(m3, (IMP)h_traceInitFrame); }
        GUI_LOG("scene trace installed (%d,%d,%d)", o_traceSetWindowScene != NULL,
                o_traceSetRootVC != NULL, o_traceInitFrame != NULL);
    });
}

static void KGInstallMakeKeyHook(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method m = class_getInstanceMethod([UIWindow class], @selector(makeKeyAndVisible));
        if (m && !o_windowMakeKey) {
            o_windowMakeKey = method_getImplementation(m);
            method_setImplementation(m, (IMP)h_windowMakeKey);
            GUI_LOG("makeKey hook installed=%d", o_windowMakeKey != NULL);
        }
        Method mk = class_getInstanceMethod([UIWindow class], @selector(makeKeyWindow));
        if (mk) o_windowMakeKeyWindow = method_getImplementation(mk);
    });
}

// NewTerm implements its app-delegate `newTab`/`addWindow` actions by asking UIApplication
// to activate a new UIScene. In this in-process host there is no independent NewTerm scene
// session: UIKit sends that request through FrontBoard for the host's scene and can block
// the main thread in a synchronous scene transaction. Reuse NewTerm's own root-controller
// tab creation path instead; that creates the terminal inside the already-hosted scene.
static IMP o_guestRequestSceneActivation;
static IMP o_guestSupportsMultipleScenes;

static BOOL h_guestSupportsMultipleScenes(UIApplication *self, SEL _cmd) {
    if (g_guestSceneDelegate && g_guestExecutablePath.length) {
        GUI_LOG("guest supportsMultipleScenes forced NO (single hosted scene)");
        return NO;
    }
    return o_guestSupportsMultipleScenes
        ? ((BOOL (*)(id, SEL))o_guestSupportsMultipleScenes)(self, _cmd) : NO;
}

static UIViewController *KGFindGuestRootViewController(UIViewController *vc, NSUInteger depth) {
    if (!vc || depth > 12) return nil;
    const char *image = class_getImageName([vc class]);
    const char *name = class_getName([vc class]);
    if (name && strstr(name, "RootViewController") && image && g_guestExecutablePath.length &&
        strstr(image, g_guestExecutablePath.fileSystemRepresentation)) {
        return vc;
    }
    UIViewController *found = KGFindGuestRootViewController(vc.presentedViewController, depth + 1);
    if (found) return found;
    for (UIViewController *child in vc.childViewControllers) {
        found = KGFindGuestRootViewController(child, depth + 1);
        if (found) return found;
    }
    return nil;
}

static void h_guestRequestSceneActivation(UIApplication *self, SEL _cmd, UISceneSession *session,
                                          NSUserActivity *userActivity,
                                          UISceneActivationRequestOptions *options,
                                          void (^errorHandler)(NSError *)) {
    if (g_guestSceneDelegate && g_guestWindow && g_guestExecutablePath.length) {
        GUI_LOG("scene activation intercepted session=%p activity=%s options=%p",
                session, userActivity.activityType.UTF8String ?: "(nil)", options);
        // A nil session is NewTerm's new-tab/new-window request. Emulate it as a tab in the
        // current in-process scene instead of entering FrontBoard's unsupported scene path.
        if (!session) {
            UIViewController *root = KGFindGuestRootViewController(g_guestWindow.rootViewController, 0);
            SEL newTab = NSSelectorFromString(@"newTab");
            if (root && [root respondsToSelector:newTab]) {
                GUI_LOG("scene activation routed to %@.newTab", NSStringFromClass(root.class).UTF8String);
                ((void (*)(id, SEL))objc_msgSend)(root, newTab);
            } else {
                GUI_LOG("scene activation suppressed: guest root/newTab unavailable root=%p", root);
            }
        } else {
            GUI_LOG("scene activation suppressed for unsupported existing session");
        }
        (void)errorHandler;
        return;
    }
    if (o_guestRequestSceneActivation) {
        ((void (*)(id, SEL, id, id, id, id))o_guestRequestSceneActivation)(
            self, _cmd, session, userActivity, options, errorHandler);
    }
}

static void KGInstallGuestSceneActivationHook(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        SEL multipleScenes = NSSelectorFromString(@"supportsMultipleScenes");
        Method supportMethod = class_getInstanceMethod(UIApplication.class, multipleScenes);
        if (supportMethod) {
            o_guestSupportsMultipleScenes = method_getImplementation(supportMethod);
            method_setImplementation(supportMethod, (IMP)h_guestSupportsMultipleScenes);
        }
        SEL selector = @selector(requestSceneSessionActivation:userActivity:options:errorHandler:);
        Method method = class_getInstanceMethod([UIApplication class], selector);
        if (method) {
            o_guestRequestSceneActivation = method_getImplementation(method);
            method_setImplementation(method, (IMP)h_guestRequestSceneActivation);
        }
        GUI_LOG("guest scene activation hooks installed multipleScenes=%d activation=%d",
                supportMethod != NULL, method != NULL);
    });
}

// A guest that declares multiple scenes (NewTerm) can ask UIKit to synchronize a transition with
// FrontBoard. The manually hosted scene has no independent FrontBoard session, and animated
// transitions through that path can wedge the host's main thread. Ordinary single-window guests
// (Sileo) never take that path, so they keep their animations — suppressing them there only made
// the whole interface feel dead.
static BOOL KGShouldSuppressGuestTransitions(NSBundle *appBundle) {
    if (KGRGetenv("KAGURA_SUPPRESS_GUEST_ANIMATIONS")) return YES;
    if (KGRGetenv("KAGURA_GUEST_ANIMATIONS")) return NO;
    NSDictionary *manifest = appBundle.infoDictionary[@"UIApplicationSceneManifest"];
    return [manifest[@"UIApplicationSupportsMultipleScenes"] boolValue];
}

static IMP o_guestPresentViewController;
static IMP o_guestDismissViewController;
static IMP o_guestNavPush;
static IMP o_guestNavPop;
static IMP o_guestNavSetViewControllers;

static BOOL KGControllerBelongsToGuest(UIViewController *vc) {
    if (!vc || !g_guestWindow) return NO;
    for (UIViewController *c = vc; c; c = c.parentViewController) {
        if (c == g_guestWindow.rootViewController) return YES;
    }
    if (vc.viewIfLoaded.window == g_guestWindow) return YES;
    UIViewController *presenter = vc.presentingViewController;
    for (UIViewController *c = presenter; c; c = c.parentViewController) {
        if (c == g_guestWindow.rootViewController) return YES;
    }
    const char *image = class_getImageName([vc class]);
    return image && g_guestExecutablePath.length &&
           strstr(image, g_guestExecutablePath.fileSystemRepresentation) != NULL;
}

static void h_guestPresentViewController(UIViewController *self, SEL _cmd,
                                         UIViewController *viewController, BOOL animated,
                                         void (^completion)(void)) {
    if (g_suppressGuestTransitions &&
        (KGControllerBelongsToGuest(self) || KGControllerBelongsToGuest(viewController))) {
        if ([viewController isKindOfClass:UIAlertController.class]) {
            UIAlertController *alert = (UIAlertController *)viewController;
            GUI_LOG("guest alert present title=%s message=%s (animation suppressed)",
                    alert.title.UTF8String ?: "(nil)", alert.message.UTF8String ?: "(nil)");
        } else if (animated) {
            GUI_LOG("guest modal presentation animation suppressed (%s)",
                    NSStringFromClass(viewController.class).UTF8String);
        }
        animated = NO;
    }
    ((void (*)(id, SEL, id, BOOL, id))o_guestPresentViewController)(self, _cmd,
                                                                    viewController, animated, completion);
}

static void h_guestDismissViewController(UIViewController *self, SEL _cmd, BOOL animated,
                                         void (^completion)(void)) {
    if (g_suppressGuestTransitions && KGControllerBelongsToGuest(self)) {
        if (animated) GUI_LOG("guest modal dismissal animation suppressed (%s)",
                              NSStringFromClass(self.class).UTF8String);
        animated = NO;
    }
    ((void (*)(id, SEL, BOOL, id))o_guestDismissViewController)(self, _cmd, animated, completion);
}

static void h_guestNavPush(UINavigationController *self, SEL _cmd,
                           UIViewController *viewController, BOOL animated) {
    if (g_suppressGuestTransitions &&
        (KGControllerBelongsToGuest(self) || KGControllerBelongsToGuest(viewController))) {
        if (animated) GUI_LOG("guest navigation push animation suppressed (%s)",
                              NSStringFromClass(viewController.class).UTF8String);
        animated = NO;
    }
    ((void (*)(id, SEL, id, BOOL))o_guestNavPush)(self, _cmd, viewController, animated);
}

static UIViewController *h_guestNavPop(UINavigationController *self, SEL _cmd, BOOL animated) {
    if (g_suppressGuestTransitions && KGControllerBelongsToGuest(self)) {
        if (animated) GUI_LOG("guest navigation pop animation suppressed");
        animated = NO;
    }
    return ((id (*)(id, SEL, BOOL))o_guestNavPop)(self, _cmd, animated);
}

static void h_guestNavSetViewControllers(UINavigationController *self, SEL _cmd,
                                        NSArray<UIViewController *> *viewControllers, BOOL animated) {
    if (g_suppressGuestTransitions && KGControllerBelongsToGuest(self)) {
        if (animated) GUI_LOG("guest navigation stack animation suppressed (%lu controllers)",
                              (unsigned long)viewControllers.count);
        animated = NO;
    }
    ((void (*)(id, SEL, id, BOOL))o_guestNavSetViewControllers)(self, _cmd, viewControllers, animated);
}

static void KGInstallGuestTransitionHooks(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method present = class_getInstanceMethod(UIViewController.class,
                            @selector(presentViewController:animated:completion:));
        Method dismiss = class_getInstanceMethod(UIViewController.class,
                            @selector(dismissViewControllerAnimated:completion:));
        Method push = class_getInstanceMethod(UINavigationController.class,
                            @selector(pushViewController:animated:));
        Method pop = class_getInstanceMethod(UINavigationController.class,
                            @selector(popViewControllerAnimated:));
        Method setStack = class_getInstanceMethod(UINavigationController.class,
                            @selector(setViewControllers:animated:));
        if (present) { o_guestPresentViewController = method_getImplementation(present);
                        method_setImplementation(present, (IMP)h_guestPresentViewController); }
        if (dismiss) { o_guestDismissViewController = method_getImplementation(dismiss);
                        method_setImplementation(dismiss, (IMP)h_guestDismissViewController); }
        if (push) { o_guestNavPush = method_getImplementation(push);
                     method_setImplementation(push, (IMP)h_guestNavPush); }
        if (pop) { o_guestNavPop = method_getImplementation(pop);
                    method_setImplementation(pop, (IMP)h_guestNavPop); }
        if (setStack) { o_guestNavSetViewControllers = method_getImplementation(setStack);
                         method_setImplementation(setStack, (IMP)h_guestNavSetViewControllers); }
        GUI_LOG("guest transition hooks installed present=%d dismiss=%d push=%d pop=%d setStack=%d",
                present != NULL, dismiss != NULL, push != NULL, pop != NULL, setStack != NULL);
    });
}

// The manually driven guest scene never goes through FrontBoard activation, so UIKit
// reports the host scene/app as inactive and suppresses the system keyboard even when
// NewTerm's own UIKeyInput is first responder. While the guest UI is up, answer the
// activation queries as ForegroundActive. Sileo (legacy path) is unaffected because the
// hook only engages once a scene-manifest guest is driving.
static IMP o_guestAppState;
static IMP o_guestSceneActivationState;

static NSInteger h_guestAppState(UIApplication *self, SEL _cmd) {
    NSInteger original = o_guestAppState ? ((NSInteger (*)(id, SEL))o_guestAppState)(self, _cmd)
                                         : UIApplicationStateInactive;
    static int logged = 0;
    if (g_guestWindow && g_guestVisible) {
        if (!logged) { logged = 1; GUI_LOG("appState hook: original=%ld forced=%ld", (long)original, (long)UIApplicationStateActive); }
        return UIApplicationStateActive;
    }
    return original;
}

static NSInteger h_guestSceneActivationState(UIScene *self, SEL _cmd) {
    NSInteger original = o_guestSceneActivationState
        ? ((NSInteger (*)(id, SEL))o_guestSceneActivationState)(self, _cmd) : UISceneActivationStateUnattached;
    static int logged = 0;
    if (g_guestWindow && g_guestVisible && self == g_hostScene) {
        if (!logged) { logged = 1; GUI_LOG("sceneState hook: original=%ld forced=%ld", (long)original, (long)UISceneActivationStateForegroundActive); }
        return UISceneActivationStateForegroundActive;
    }
    return original;
}

static void KGInstallGuestActivationHooks(UIWindowScene *scene) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // iOS 27's sharedApplication/scene may be Swift subclasses that override these
        // methods; swizzle on the ACTUAL class or the replacement never runs.
        Class appClass = [[UIApplication sharedApplication] class];
        Method appState = class_getInstanceMethod(appClass, @selector(applicationState));
        if (appState) {
            o_guestAppState = method_getImplementation(appState);
            method_setImplementation(appState, (IMP)h_guestAppState);
        }
        Class sceneClass = scene ? [scene class] : [UIScene class];
        Method sceneState = class_getInstanceMethod(sceneClass, @selector(activationState));
        if (sceneState) {
            o_guestSceneActivationState = method_getImplementation(sceneState);
            method_setImplementation(sceneState, (IMP)h_guestSceneActivationState);
        }
        GUI_LOG("guest activation hooks installed appClass=%s(%d) sceneClass=%s(%d)",
                class_getName(appClass), appState != NULL,
                class_getName(sceneClass), sceneState != NULL);
    });
}

static unsigned long g_kbdWillShowCount, g_kbdDidShowCount;
// Last known keyboard height from the notification stream. Used by the deadlock watchdog so a
// focus change that keeps an already-visible keyboard up is not mistaken for a stuck request.
static CGFloat g_kbdEndHeight;
static unsigned long KGKeyboardWillShowCount(void) { return g_kbdWillShowCount; }
static unsigned long KGKeyboardDidShowCount(void) { return g_kbdDidShowCount; }

// Experimental (KAGURA_PATCH_FB_UPDATE=1): the keyboard/first-responder machinery schedules a
// main-queue block that synchronously asks FrontBoard to update the scene (UIKitCore+0x6a0940,
// confirmed by thread dumps). FB never answers in this replica host, wedging the main thread.
// Replace that call with a no-op and see whether the keyboard proceeds without it.
// Experimental (KAGURA_NO_SYSKEYBOARD=1): suppress the system keyboard request for guest
// responders. Focusing a text field currently schedules a UIKit main-queue block that
// synchronously waits on FrontBoard (never answers here) and wedges the main thread.
// If the responder does not "require a keyboard", UIKit skips that path; text is then
// injected from the host keyboard via -insertText:/-deleteBackward.
static BOOL sbh_no_keyboard_for_guest(id self, SEL _cmd) {
    UIView *view = [self isKindOfClass:UIView.class] ? (UIView *)self : nil;
    BOOL guest = NO;
    if (view && g_guestWindow) {
        for (UIView *v = view; v; v = v.superview) if (v == g_guestWindow) { guest = YES; break; }
        if (!guest && view.window == g_guestWindow) guest = YES;
    }
    if (guest) {
        static int logged = 0;
        if (!logged) { logged = 1; GUI_LOG("no-syskeyboard: suppressed keyboard requirement for %s", class_getName([self class])); }
        return NO;
    }
    return YES;
}
// System keyboard policy. Default: let UIKit request the real keyboard. The host-built
// keyboard is opt-in with KAGURA_NO_SYSKEYBOARD=1; KAGURA_ALLOW_SYSKEYBOARD=1 forces the
// system keyboard even if the suppression variable is also present.
static BOOL KGSystemKeyboardSuppressed(void) {
    if (KGRGetenv("KAGURA_ALLOW_SYSKEYBOARD")) return NO;
    return KGRGetenv("KAGURA_NO_SYSKEYBOARD") != NULL;
}

static void KGInstallNoSystemKeyboardHook(void) {
    if (!KGSystemKeyboardSuppressed()) {
        GUI_LOG("no-syskeyboard: NOT installed (system keyboard allowed; "
                "KAGURA_NO_SYSKEYBOARD=1 opts into the host keyboard)");
        return;
    }
    SEL selector = NSSelectorFromString(@"_requiresKeyboardWhenFirstResponder");
    Method method = class_getInstanceMethod(UIResponder.class, selector);
    if (!method) { GUI_LOG("no-syskeyboard: selector missing"); return; }
    static IMP original;
    original = method_getImplementation(method);
    method_setImplementation(method, (IMP)sbh_no_keyboard_for_guest);
    GUI_LOG("no-syskeyboard: hook installed (orig=%p)", original);
}

// One-line snapshot of the whole keyboard chain: responder, window/key state, scene
// activation, the scene's keyboard delegate, and the shared UIKeyboardImpl. Written on the
// main thread; safe to call repeatedly.
static void KGLogKeyboardState(const char *tag, UIView *field) {
    UIApplication *app = [UIApplication sharedApplication];
    UIWindow *win = field.window;
    UIWindowScene *scene = g_hostScene ?: win.windowScene;
    id kbd = nil;
    SEL kbdSel = NSSelectorFromString(@"_keyboardSceneDelegate");
    if (scene && [scene respondsToSelector:kbdSel])
        kbd = ((id (*)(id, SEL))objc_msgSend)(scene, kbdSel);
    Class implCls = NSClassFromString(@"UIKeyboardImpl");
    id active = implCls ? ((id (*)(id, SEL))objc_msgSend)(implCls, NSSelectorFromString(@"activeInstance")) : nil;
    BOOL visible = NO, onScreen = NO;
    if (active) {
        if ([active respondsToSelector:NSSelectorFromString(@"isVisible")])
            visible = ((BOOL (*)(id, SEL))objc_msgSend)(active, NSSelectorFromString(@"isVisible"));
        if ([active respondsToSelector:NSSelectorFromString(@"isOnScreen")])
            onScreen = ((BOOL (*)(id, SEL))objc_msgSend)(active, NSSelectorFromString(@"isOnScreen"));
    }
    UIWindow *key = app.keyWindow;
    GUI_LOG("kbd-state[%s] field=%s first=%d win=%s(%p lvl=%.0f key=%d) "
            "appKey=%s(%p lvl=%.0f root=%s) guestWin=%p guestKey=%d guestVisible=%d "
            "sceneState=%ld kbdDelegate=%s impl=%s visible=%d onScreen=%d kbdH=%.0f willShow=%lu didShow=%lu",
            tag,
            field ? class_getName(field.class) : "nil",
            field ? (int)field.isFirstResponder : -1,
            win ? class_getName(win.class) : "nil", win, win ? (double)win.windowLevel : -1.0,
            win ? (int)win.isKeyWindow : -1,
            key ? class_getName(key.class) : "nil", key, key ? (double)key.windowLevel : -1.0,
            key.rootViewController ? class_getName(key.rootViewController.class) : "nil",
            g_guestWindow, g_guestWindow ? (int)g_guestWindow.isKeyWindow : -1,
            (int)g_guestVisible,
            (long)(scene ? scene.activationState : -1),
            kbd ? class_getName([kbd class]) : "nil",
            active ? class_getName([active class]) : "nil",
            (int)visible, (int)onScreen, g_kbdEndHeight,
            KGKeyboardWillShowCount(), KGKeyboardDidShowCount());
}

// Logs the keyboard chain now, again shortly after, and dumps all threads if UIKit has not
// posted willShow by 2.5 s. The tag must be a string literal (it is captured by a background
// block). Nothing is scheduled when the host keyboard is the active backend.
static void KGNoteKeyboardRequest(UIView *field, const char *tag) {
    KGLogKeyboardState(tag, field);
    if (KGSystemKeyboardSuppressed()) return;
    NSString *t = @(tag);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        KGLogKeyboardState([t stringByAppendingString:@"+0.5s"].UTF8String, field);
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        KGLogKeyboardState([t stringByAppendingString:@"+1.5s"].UTF8String, field);
    });
    static BOOL dumped;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        if (!dumped && g_kbdEndHeight <= 0) {
            dumped = YES;
            GUI_LOG("syskeyboard: no willShow 2.5s after %s; dumping threads", tag);
            extern void dump_threads_pc(void);
            dump_threads_pc();
        }
    });
}

// Host keyboard trigger: when suppression is on, a guest text field becoming first responder
// shows the host keyboard. With the system keyboard allowed this only records state; the real
// keyboard must come from UIKit.
static IMP o_tf_focus;
static IMP o_tv_focus;
static void sbh_guest_field_focused(UIView *field) {
    if (!g_guestWindow || !g_guestVisible) return;
    BOOL inGuest = NO;
    for (UIView *v = field; v; v = v.superview) if (v == g_guestWindow) { inGuest = YES; break; }
    if (!inGuest && field.window == g_guestWindow) inGuest = YES;
    if (!inGuest) return;

    // Per-focus state logging is opt-in; the probes below always log. The host-keyboard path
    // still logs when it actually shows.
    if (KGRGetenv("KAGURA_KEYBOARD_DEBUG")) KGNoteKeyboardRequest(field, "guest-focus");
    if (!KGSystemKeyboardSuppressed()) return;

    dispatch_async(dispatch_get_main_queue(), ^{
        KGGuestKeyboardPrepare();
        if (g_kbdWindow) {
            g_kbdWindow.hidden = NO;
            KGGuestKeyboardApplyInset(YES);
            GUI_LOG("guest field focus -> host keyboard shown (%s)", class_getName(field.class));
        }
    });
}
static BOOL h_tf_focus(UITextField *self, SEL _cmd) {
    BOOL result = o_tf_focus ? ((BOOL (*)(id, SEL))o_tf_focus)(self, _cmd) : NO;
    if (result) sbh_guest_field_focused(self);
    return result;
}
static BOOL h_tv_focus(UITextView *self, SEL _cmd) {
    BOOL result = o_tv_focus ? ((BOOL (*)(id, SEL))o_tv_focus)(self, _cmd) : NO;
    if (result) sbh_guest_field_focused(self);
    return result;
}
static void KGInstallGuestFieldFocusHook(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method tf = class_getInstanceMethod(UITextField.class, @selector(becomeFirstResponder));
        if (tf) { o_tf_focus = method_getImplementation(tf); method_setImplementation(tf, (IMP)h_tf_focus); }
        Method tv = class_getInstanceMethod(UITextView.class, @selector(becomeFirstResponder));
        if (tv) { o_tv_focus = method_getImplementation(tv); method_setImplementation(tv, (IMP)h_tv_focus); }
        GUI_LOG("guest field focus hook installed tf=%d tv=%d", tf != NULL, tv != NULL);
    });
}

static void sbh_fbupdate_stub(void) {}
static void KGInstallFBUpdatePatch(void) {
    if (!KGRGetenv("KAGURA_PATCH_FB_UPDATE")) return;
    Dl_info info = {};
    if (!dladdr((const void *)UIApplicationMain, &info) || !info.dli_fbase) {
        GUI_LOG("fb-update patch: UIKitCore base not found");
        return;
    }
    void *target = (void *)((uintptr_t)info.dli_fbase + 0x6a0940);
    kern_return_t kr = litehook_hook_function(target, (void *)sbh_fbupdate_stub);
    GUI_LOG("fb-update patch: target=%p kr=%d", target, kr);
}

// Experimental (KAGURA_KBD_DELEGATE=1): install a UIKeyboardSceneDelegate on the host scene.
// The scene never received one (FrontBoard never drove it), and UIKit may be trying to
// register the scene as a keyboard host through FrontBoard when a first responder appears —
// the call that wedges the main thread. Give the scene its delegate up front and see whether
// the keyboard path completes without the FB round trip.
static void KGInstallKeyboardSceneDelegate(void) {
    if (!KGRGetenv("KAGURA_KBD_DELEGATE") || !g_hostScene) return;
    Class cls = NSClassFromString(@"UIKeyboardSceneDelegate");
    if (!cls) { GUI_LOG("kbd-delegate: class missing"); return; }
    id delegate = [[cls alloc] init];
    if (!delegate) { GUI_LOG("kbd-delegate: alloc failed"); return; }
    SEL sceneSel = sel_registerName("setScene:");
    if ([delegate respondsToSelector:sceneSel]) {
        @try { ((void (*)(id, SEL, id))objc_msgSend)(delegate, sceneSel, g_hostScene); }
        @catch (NSException *e) { GUI_LOG("kbd-delegate: setScene threw %s", e.reason.UTF8String); }
    } else {
        for (Class c = cls; c && c != NSObject.class; c = class_getSuperclass(c)) {
            unsigned count = 0;
            Ivar *ivars = class_copyIvarList(c, &count);
            for (unsigned i = 0; i < count; i++) {
                if (strcmp(ivar_getName(ivars[i]), "_scene")) continue;
                object_setIvar(delegate, ivars[i], g_hostScene);
            }
            free(ivars);
        }
    }
    SEL installSel = sel_registerName("_setKeyboardSceneDelegate:");
    if ([g_hostScene respondsToSelector:installSel]) {
        @try { ((void (*)(id, SEL, id))objc_msgSend)(g_hostScene, installSel, delegate); }
        @catch (NSException *e) { GUI_LOG("kbd-delegate: install threw %s", e.reason.UTF8String); }
    } else {
        // UIKit often blocks KVC ivar access (accessInstanceVariablesDirectly=NO); write the
        // ivar directly instead.
        BOOL installed = NO;
        for (Class c = [g_hostScene class]; c && c != NSObject.class; c = class_getSuperclass(c)) {
            unsigned count = 0;
            Ivar *ivars = class_copyIvarList(c, &count);
            for (unsigned i = 0; i < count; i++) {
                if (strcmp(ivar_getName(ivars[i]), "_keyboardSceneDelegate")) continue;
                object_setIvar(g_hostScene, ivars[i], delegate);
                installed = YES;
            }
            free(ivars);
        }
        GUI_LOG("kbd-delegate: ivar install=%d", installed);
    }
    GUI_LOG("kbd-delegate: installed %s on scene", class_getName([delegate class]));
}

static void KGInstallKeyboardNotificationLogging(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray<NSNotificationName> *names = @[UIKeyboardWillShowNotification,
                                               UIKeyboardDidShowNotification,
                                               UIKeyboardWillHideNotification,
                                               UIKeyboardDidHideNotification,
                                               UIKeyboardDidChangeFrameNotification];
        for (NSNotificationName name in names) {
            [[NSNotificationCenter defaultCenter] addObserverForName:name object:nil
                                                              queue:NSOperationQueue.mainQueue
                                                         usingBlock:^(NSNotification *note) {
                if ([note.name isEqualToString:UIKeyboardWillShowNotification]) g_kbdWillShowCount++;
                if ([note.name isEqualToString:UIKeyboardDidShowNotification]) g_kbdDidShowCount++;
                NSValue *endValue = note.userInfo[UIKeyboardFrameEndUserInfoKey];
                CGRect end = endValue ? endValue.CGRectValue : CGRectZero;
                if ([note.name isEqualToString:UIKeyboardWillHideNotification] ||
                    [note.name isEqualToString:UIKeyboardDidHideNotification])
                    g_kbdEndHeight = 0;
                else if (endValue)
                    g_kbdEndHeight = end.size.height;
                NSNumber *local = note.userInfo[UIKeyboardIsLocalUserInfoKey];
                GUI_LOG("keyboard-notify %s end=%.0fx%.0f@%.0f,%.0f local=%d userInfoKeys=%s",
                        note.name.UTF8String, end.size.width, end.size.height,
                        end.origin.x, end.origin.y, local ? local.boolValue : -1,
                        [[note.userInfo.allKeys componentsJoinedByString:@","] UTF8String]);
            }];
        }
        GUI_LOG("keyboard-notify observers installed");
    });
}

static void h_guestAppDelegateNewTab(id self, SEL _cmd) {
    (void)self;
    NSString *selectorName = NSStringFromSelector(_cmd);
    UIViewController *root = KGFindGuestRootViewController(g_guestWindow.rootViewController, 0);
    SEL rootNewTab = NSSelectorFromString(@"newTab");
    if (!root || ![root respondsToSelector:rootNewTab]) {
        GUI_LOG("%s routed locally but guest RootViewController.newTab was not found", selectorName.UTF8String);
        return; // never fall through to the unsupported FrontBoard scene activation path
    }
    GUI_LOG("%s routed to guest RootViewController.newTab", selectorName.UTF8String);
    void (^createTab)(void) = ^{
        ((void (*)(id, SEL))objc_msgSend)(root, rootNewTab);
    };
    if (NSThread.isMainThread) createTab();
    else dispatch_async(dispatch_get_main_queue(), createTab);
}

static void h_guestAppDelegateOpenSettings(id self, SEL _cmd) {
    (void)self;
    UIViewController *root = KGFindGuestRootViewController(g_guestWindow.rootViewController, 0);
    SEL openSettings = NSSelectorFromString(@"openSettings");
    if (!root || ![root respondsToSelector:openSettings]) {
        GUI_LOG("AppDelegate.openSettings routed locally but guest root settings action is unavailable");
        return;
    }
    GUI_LOG("AppDelegate.openSettings routed to guest RootViewController.openSettings");
    ((void (*)(id, SEL))objc_msgSend)(root, openSettings);
}

static void KGInvokeGuestRootAction(const char *selectorName, const char *label) {
    UIViewController *root = KGFindGuestRootViewController(g_guestWindow.rootViewController, 0);
    SEL selector = sel_registerName(selectorName);
    if (!root || ![root respondsToSelector:selector]) {
        GUI_LOG("NewTerm toolbar %s: root action %s unavailable", label, selectorName);
        return;
    }
    GUI_LOG("NewTerm toolbar %s routed to RootViewController.%s", label, selectorName);
    ((void (*)(id, SEL))objc_msgSend)(root, selector);
}

static void h_guestToolbarAddTerminal(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    KGInvokeGuestRootAction("newTab", "addTerminal");
}

static void h_guestToolbarOpenSettings(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    KGInvokeGuestRootAction("openSettings", "openSettings");
}

static void KGInstallGuestAppDelegateTabHooks(Class delegateClass) {
    if (!delegateClass || !g_guestExecutablePath.length ||
        ![NSStringFromClass(delegateClass) containsString:@"NewTerm"]) return;
    Method newTab = class_getInstanceMethod(delegateClass, NSSelectorFromString(@"newTab"));
    Method addWindow = class_getInstanceMethod(delegateClass, NSSelectorFromString(@"addWindow"));
    if (newTab) method_setImplementation(newTab, (IMP)h_guestAppDelegateNewTab);
    if (addWindow) method_setImplementation(addWindow, (IMP)h_guestAppDelegateNewTab);
    GUI_LOG("NewTerm app-delegate actions routed locally newTab=%d addWindow=%d",
            newTab != NULL, addWindow != NULL);
}

static void KGInstallGuestAppDelegateSettingsHook(Class delegateClass) {
    if (!delegateClass || ![NSStringFromClass(delegateClass) containsString:@"NewTerm"]) return;
    Method method = class_getInstanceMethod(delegateClass, NSSelectorFromString(@"openSettings"));
    if (method) method_setImplementation(method, (IMP)h_guestAppDelegateOpenSettings);
    GUI_LOG("NewTerm settings action routed locally=%d", method != NULL);
}

static void KGInstallGuestToolbarHooks(void) {
    Class cls = NSClassFromString(@"NewTerm.TabToolbarViewController");
    if (!cls && g_guestExecutablePath.length) {
        unsigned int count = 0;
        Class *classes = objc_copyClassList(&count);
        const char *guestPath = g_guestExecutablePath.fileSystemRepresentation;
        for (unsigned int i = 0; i < count && !cls; i++) {
            const char *name = class_getName(classes[i]);
            const char *image = class_getImageName(classes[i]);
            if (name && image && strstr(name, "TabToolbarViewController") && strstr(image, guestPath))
                cls = classes[i];
        }
        free(classes);
    }
    Method add = cls ? class_getInstanceMethod(cls, NSSelectorFromString(@"addTerminal")) : NULL;
    Method settings = cls ? class_getInstanceMethod(cls, NSSelectorFromString(@"openSettings")) : NULL;
    if (add) method_setImplementation(add, (IMP)h_guestToolbarAddTerminal);
    if (settings) method_setImplementation(settings, (IMP)h_guestToolbarOpenSettings);
    GUI_LOG("NewTerm toolbar hooks installed class=%s add=%d settings=%d",
            cls ? class_getName(cls) : "(nil)", add != NULL, settings != NULL);
}

static void KGGuestUIDumpHierarchy(UIView *root, int depth) {
    if (!root || depth > 6) return;
    NSString *cls = NSStringFromClass([root class]);
    CGRect f = [root convertRect:root.bounds toView:nil];
    GUI_LOG("tree: %*s%s @(%.0f,%.0f %.0fx%.0f)%s", depth * 2, "", cls.UTF8String,
            f.origin.x, f.origin.y, f.size.width, f.size.height,
            [root isKindOfClass:UIControl.class] ? " (control)" : "");
    for (UIView *sv in root.subviews) KGGuestUIDumpHierarchy(sv, depth + 1);
}

// Fire whatever action machinery is attached to a view (control actions, tap gesture
// recognizers) — the "tap a button without synthesizing touches" fallback.
static void KGGuestUIActivateView(UIView *v) {
    if (!v) return;
    // Fire the nearest UIControl in the superview chain (buttons, cells backed by controls).
    for (UIView *u = v; u; u = u.superview) {
        if ([u isKindOfClass:UIControl.class]) {
            GUI_LOG("tap: firing control %s", class_getName([u class]));
            [(UIControl *)u sendActionsForControlEvents:UIControlEventTouchUpInside];
            return;
        }
    }
    // UITableViewCell: drive the table's own delegate (Sileo-style lists).
    UIView *u = v;
    while (u) {
        UITableView *tv = (UITableView *)u;
        if ([tv isKindOfClass:UITableView.class]) {
            NSIndexPath *ip = [tv indexPathForRowAtPoint:[v convertPoint:v.bounds.origin toView:tv]];
            if (ip) {
                @try { [tv.delegate tableView:tv didSelectRowAtIndexPath:ip]; GUI_LOG("tap: table didSelect %lu", (unsigned long)ip.row); }
                @catch (NSException *e) { GUI_LOG("tap: table select threw %s", e.reason.UTF8String); }
                return;
            }
        }
        u = u.superview;
    }
    GUI_LOG("tap: no activatable control at hit=%s", class_getName([v class]));
}

static void KGGuestUITapAtPoint(CGPoint ptInWindow) {
    UIWindow *w = g_guestWindow ?: [UIApplication sharedApplication].keyWindow;
    if (!w) { GUI_LOG("tap: no guest window"); return; }
    UIView *hit = [w hitTest:ptInWindow withEvent:nil];
    GUI_LOG("tap: point %.0f,%.0f hit=%s", ptInWindow.x, ptInWindow.y, hit ? NSStringFromClass([hit class]).UTF8String : "(nil)");
    UIView *v = hit;
    while (v && v != w) {
        if ([v isKindOfClass:UIControl.class] || v.gestureRecognizers.count) break;
        v = v.superview;
    }
    if (!v || v == w) {
        UIView *hitView = hit;
        // UIBarButtonItem path: the nav-bar buttons (＋, key, gear) usually have no recognizer.
        UINavigationController *nc = nil;
        if ([g_guestWindow.rootViewController isKindOfClass:UINavigationController.class]) {
            nc = (UINavigationController *)g_guestWindow.rootViewController;
        }
        if (nc) {
            UINavigationItem *item = nc.topViewController.navigationItem;
            NSMutableArray *bars = [NSMutableArray array];
            if (item.leftBarButtonItems) [bars addObjectsFromArray:item.leftBarButtonItems];
            if (item.rightBarButtonItems) [bars addObjectsFromArray:item.rightBarButtonItems];
            for (UIBarButtonItem *bi in bars) {
                id frameObj = nil;
                @try { frameObj = [bi valueForKey:@"_viewFrame"]; } @catch (NSException *e) {}
                if (![frameObj isKindOfClass:NSValue.class]) continue;
                CGRect bf = [(NSValue *)frameObj CGRectValue];
                if (CGRectIsEmpty(bf) || !CGRectContainsPoint(bf, ptInWindow)) continue;
                id target = bi.target;
                SEL action = bi.action;
                if (target && action) {
                    GUI_LOG("tap: firing bar button %@", bi.title ?: bi.description);
                    ((void (*)(id, SEL, id))objc_msgSend)(target, action, bi);
                    return;
                }
            }
        }
        (void)hitView;
        GUI_LOG("tap: nothing activatable at point"); return;
    }
    KGGuestUIActivateView(v);
}

static void KGScheduleAutoTap(void) {
    if (!KGRGetenv("KAGURA_GUEST_AUTOTAP")) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        UIWindow *w = g_guestWindow;
        if (!w) { GUI_LOG("autotap: no guest window yet"); return; }
        GUI_LOG("autotap: hierarchy dump of guest window");
        KGGuestUIDumpHierarchy(w, 0);
    });
    // Env format "x,y;x2,y2;x3,y3" — one tap per point, 6 s apart (window-local points).
    NSString *spec = @(KGRGetenv("KAGURA_GUEST_AUTOTAP"));
    NSArray<NSString *> *pts = [spec componentsSeparatedByString:@";"];
    [pts enumerateObjectsUsingBlock:^(NSString *s, NSUInteger idx, BOOL *stop2) {
        NSArray<NSString *> *xy = [s componentsSeparatedByString:@","];
        if (xy.count != 2) return;
        CGFloat x = [(NSString *)xy[0] doubleValue], y = [(NSString *)xy[1] doubleValue];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)((10 + idx * 8) * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            GUI_LOG("autotap %lu: %.0f,%.0f", (unsigned long)idx, x, y);
            KGGuestUITapAtPoint(CGPointMake(x, y));
        });
    }];
}

static void KGScheduleAutoSequence(void) {
    if (!KGRGetenv("KAGURA_GUEST_AUTOSEQ")) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        GUI_LOG("autoseq: 1) capture guest (Sileo fullscreen)");
        KGCaptureWindow(g_guestWindow, @"seq1_guest");
        GUI_LOG("autoseq: 2) tap home overlay");
        KGGuestUIReturnHome();
        KGCaptureWindow(g_homeWindow, @"seq2_home");
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(14 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        // Use the real Sileo icon view as the animation origin, like a real tap would.
        UIView *iconView = KGFindIconViewForBundle(@"Sileo");
        GUI_LOG("autoseq: 3) re-tap Sileo icon (resume, icon=%s)", iconView ? class_getName([iconView class]) : "-");
        KGAnimateGuestIn(nil, iconView);
        KGCaptureWindow(g_guestWindow, @"seq3_resume");
        GUI_LOG("autoseq: done");
    });
}

// Opt-in, one-action probe. Does not synthesize screen touches or create new sessions.
static void KGScheduleGuestUIProbe(void) {
    const char *spec = KGRGetenv("KAGURA_UI_PROBE");
    if (!spec) return;
    static BOOL scheduled;
    if (scheduled) return;
    scheduled = YES;
    NSString *action = @(spec);
    // Default 5 s after the home bar is installed; the guest autolaunch + Sileo startup needs
    // longer, so tests that load a guest set KAGURA_UI_PROBE_AT.
    double delay = KGRGetenv("KAGURA_UI_PROBE_AT") ? atof(KGRGetenv("KAGURA_UI_PROBE_AT")) : 5.0;
    if (delay < 0) delay = 0;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        GUI_LOG("ui-probe action=%s enter", action.UTF8String);
        if ([action isEqualToString:@"settings"]) {
            UIViewController *root = KGFindGuestRootViewController(g_guestWindow.rootViewController, 0);
            SEL selector = NSSelectorFromString(@"openSettings");
            if ([root respondsToSelector:selector])
                ((void (*)(id, SEL))objc_msgSend)(root, selector);
        } else if ([action isEqualToString:@"kbd"]) {
            KGGuestKeyboardToggle();
        } else if ([action isEqualToString:@"viewdump"]) {
            KGDumpGuestViewTree(g_guestWindow);
        } else if ([action isEqualToString:@"popupdump"]) {
            __block UIViewController *root = g_guestWindow.rootViewController ?: KGFindGuestRootViewController(g_guestWindow.rootViewController, 0);
            if (!KGFindPopupBarView(g_guestWindow)) {
                // No queue in this launch, so stand one up by hand: the geometry and the hit testing
                // of LNPopupController do not depend on whose controller sits inside the bar.
                UITableViewController *tvc = [[UITableViewController alloc] initWithStyle:UITableViewStylePlain];
                [tvc.tableView registerClass:[UITableViewCell class] forCellReuseIdentifier:@"probe"];
                tvc.view.backgroundColor = [UIColor systemBackgroundColor];
                UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:tvc];
                SEL present = NSSelectorFromString(@"presentPopupBarWithContentViewController:animated:completion:");
                if (root && [root respondsToSelector:present]) {
                    GUI_LOG("popupdump: presenting a probe popup bar on %s", class_getName(root.class));
                    ((void (*)(id, SEL, id, BOOL, id))objc_msgSend)(root, present, nav, YES, nil);
                } else {
                    GUI_LOG("popupdump: %s cannot present a popup bar",
                            root ? class_getName(root.class) : "nil");
                }
            } else {
                GUI_LOG("popupdump: guest already has a popup bar");
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                SEL openPopup = NSSelectorFromString(@"openPopupAnimated:completion:");
                if (root && [root respondsToSelector:openPopup]) {
                    GUI_LOG("popupdump: opening popup on %s", class_getName(root.class));
                    ((void (*)(id, SEL, BOOL, id))objc_msgSend)(root, openPopup, YES, nil);
                }
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    KGRepairPopup();
                    KGPopupDiagnose(CGPointMake(195, 300));
                });
            });
        } else if ([action isEqualToString:@"textloop"]) {
            // The guest is driven by hand here, so the UI is sampled on a timer: whatever screen
            // the guest is on when something goes wrong (an install error, a prompt) lands in
            // kagura.log without needing to catch the moment interactively.
            double interval = KGRGetenv("KAGURA_UI_PROBE_INTERVAL") ? atof(KGRGetenv("KAGURA_UI_PROBE_INTERVAL")) : 10.0;
            int count = KGRGetenv("KAGURA_UI_PROBE_COUNT") ? atoi(KGRGetenv("KAGURA_UI_PROBE_COUNT")) : 40;
            if (interval < 1.0) interval = 1.0;
            if (count < 1 || count > 600) count = 40;
            for (int i = 0; i < count; i++) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                             (int64_t)((delay + i * interval) * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    UIViewController *root = g_guestWindow.rootViewController;
                    UIViewController *presented = root.presentedViewController;
                    int budget = 150;
                    GUI_LOG("textdump#%d begin root=%s presented=%s", i + 1,
                            root ? class_getName(root.class) : "nil",
                            presented ? class_getName(presented.class) : "nil");
                    KGDumpGuestViewText(g_guestWindow, 0, &budget);
                    GUI_LOG("textdump#%d end remaining=%d", i + 1, budget);
                });
            }
        } else if ([action isEqualToString:@"textdump"]) {
            int budget = 200;
            KGDumpGuestViewText(g_guestWindow, 0, &budget);
            GUI_LOG("ui-probe textdump done remaining=%d", budget);
        } else if ([action isEqualToString:@"type"]) {
            UIView *input = KGFindGuestTerminalKeyInput(g_guestWindow, 0);
            BOOL accepted = input ? [input becomeFirstResponder] : NO;
            GUI_LOG("ui-probe type input=%s accepted=%d first=%d",
                    input ? class_getName(input.class) : "nil", accepted,
                    input ? (int)input.isFirstResponder : -1);
            if (input) {
                KGNoteKeyboardRequest(input, "type");
                const char *probeCmd = KGRGetenv("KAGURA_UI_PROBE_CMD");
                NSString *text = (probeCmd && probeCmd[0])
                    ? [NSString stringWithFormat:@"%s\r", probeCmd]
                    : @"echo shell-ok\r";
                ((void (*)(id, SEL, id))objc_msgSend)(input, @selector(insertText:), text);
                GUI_LOG("ui-probe type sent %s", text.UTF8String);
                if (KGRGetenv("KAGURA_UI_PROBE_HIDE_KBD")) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                                   dispatch_get_main_queue(), ^{
                        [input resignFirstResponder];
                        GUI_LOG("ui-probe type resigned terminal input (keyboard hidden)");
                    });
                }
            }
        } else if ([action isEqualToString:@"search"]) {
            // Sileo: select the Search tab (the field does not exist on the default tab), then
            // focus whatever text control that tab installs.
            UIViewController *root = g_guestWindow.rootViewController;
            UITabBarController *tabs = [root isKindOfClass:UITabBarController.class] ? (UITabBarController *)root : nil;
            NSInteger index = -1;
            for (NSUInteger i = 0; i < tabs.viewControllers.count; i++) {
                UIViewController *vc = tabs.viewControllers[i];
                NSString *title = vc.tabBarItem.title ?: @"";
                NSString *cls = NSStringFromClass(vc.class);
                GUI_LOG("ui-probe search tab %lu title=%s class=%s",
                        (unsigned long)i, title.UTF8String, cls.UTF8String);
                NSString *lower = [NSString stringWithFormat:@"%@ %@", title, cls].lowercaseString;
                if ([lower containsString:@"search"] || [title containsString:@"検索"]) index = (NSInteger)i;
            }
            // Sileo's last tab is Search even when the title is localized differently.
            if (index < 0 && tabs.viewControllers.count) index = (NSInteger)tabs.viewControllers.count - 1;
            if (tabs && index >= 0) {
                tabs.selectedIndex = (NSUInteger)index;
                GUI_LOG("ui-probe search selected tab %ld", (long)index);
            } else {
                GUI_LOG("ui-probe search no tab found (tabs=%s)", tabs ? "yes" : "nil");
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                UIView *field = KGFindFirstTextInput(g_guestWindow, 0);
                if (!field) {
                    NSMutableArray *stack = [NSMutableArray arrayWithObject:g_guestWindow ?: (id)[NSNull null]];
                    int seen = 0;
                    while (stack.count && seen < 80) {
                        id obj = stack.lastObject;
                        [stack removeLastObject];
                        seen++;
                        if (![obj isKindOfClass:UIView.class]) continue;
                        UIView *v = obj;
                        NSString *cls = NSStringFromClass(v.class);
                        if ([cls containsString:@"Search"] || [cls containsString:@"Text"] ||
                            [cls containsString:@"Field"])
                            GUI_LOG("ui-probe search candidate %s", cls.UTF8String);
                        [stack addObjectsFromArray:v.subviews];
                    }
                }
                BOOL ok = field ? [field becomeFirstResponder] : NO;
                GUI_LOG("ui-probe search field=%s accepted=%d first=%d",
                        field ? class_getName(field.class) : "nil", ok,
                        field ? (int)field.isFirstResponder : -1);
                if (field) KGNoteKeyboardRequest(field, "search");
            });
        } else if ([action isEqualToString:@"raw"]) {
            extern int KGExecBridgeRawPtyWrite(const char *bytes);
            int wrote = KGExecBridgeRawPtyWrite("echo raw-ok\r");
            GUI_LOG("ui-probe raw pty write=%d", wrote);
        } else if ([action isEqualToString:@"textfocus"]) {
            // Sileo-style guests: locate the first editable text control, focus it, and record
            // the full input chain (target / first responder / key window / scene / keyboard).
            UIView *field = KGFindFirstTextInput(g_guestWindow, 0);
            UIApplication *app = [UIApplication sharedApplication];
            GUI_LOG("ui-probe textfocus field=%s editable=%d before=%d keyWindow=%s sceneState=%ld",
                    field ? class_getName(field.class) : "nil",
                    field ? (int)([field isKindOfClass:UITextView.class] ? ((UITextView *)field).editable
                                  : ((UITextField *)field).isEnabled) : -1,
                    field ? (int)field.isFirstResponder : -1,
                    app.keyWindow ? class_getName(app.keyWindow.class) : "nil",
                    (long)(g_hostScene ? g_hostScene.activationState : -1));
            BOOL accepted = [field becomeFirstResponder];
            GUI_LOG("ui-probe textfocus accepted=%d first=%d", accepted, field.isFirstResponder);
            if (field) KGNoteKeyboardRequest(field, "textfocus");
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                UIApplication *app2 = [UIApplication sharedApplication];
                BOOL keyboardWindow = NO;
                NSMutableString *winList = [NSMutableString string];
                for (UIWindow *w in app2.windows) {
                    NSString *cls = NSStringFromClass(w.class);
                    if ([cls containsString:@"Keyboard"]) keyboardWindow = YES;
                    [winList appendFormat:@" %@@%.0f%@", cls, (double)w.windowLevel,
                        w.isKeyWindow ? @"(key)" : @""];
                }
                GUI_LOG("ui-probe textfocus after first=%d keyboardWindow=%d willShow=%d didShow=%d windows:%@",
                        field.isFirstResponder, keyboardWindow, KGKeyboardWillShowCount(),
                        KGKeyboardDidShowCount(), winList);
                KGLogKeyboardState("textfocus+1.5s", field);
            });
        } else if ([action isEqualToString:@"selcheck"]) {
            NSArray<NSString *> *candidates = @[@"_requiresKeyboardWhenFirstResponder", @"_requiresKeyboard",
                                                @"requiresKeyboardWhenFirstResponder", @"_disableAutomaticKeyboard",
                                                @"_keyboardSceneDelegate", @"_isHostedByKeyboard", @"inputView"];
            for (NSString *name in candidates)
                GUI_LOG("ui-probe selcheck %s UIResponder=%d UITextField=%d",
                        name.UTF8String, [UIResponder instancesRespondToSelector:NSSelectorFromString(name)],
                        [UITextField instancesRespondToSelector:NSSelectorFromString(name)]);
        } else if ([action isEqualToString:@"hostfield"]) {
            // P0: does the SYSTEM keyboard appear for a text field in the HOST's own window?
            // (No guest involved; the no-system-keyboard shim only covers guest-window views.)
            UIWindow *hostWindow = g_homeWindow ?: UIApplication.sharedApplication.keyWindow;
            UITextField *field = [[UITextField alloc] initWithFrame:CGRectMake(40, 300, 300, 40)];
            field.placeholder = @"host-probe";
            field.backgroundColor = [UIColor whiteColor];
            [hostWindow.rootViewController.view addSubview:field];
            BOOL ok = [field becomeFirstResponder];
            GUI_LOG("ui-probe hostfield window=%s accepted=%d first=%d key=%d",
                    hostWindow ? class_getName(hostWindow.class) : "nil", ok,
                    field.isFirstResponder, hostWindow ? hostWindow.isKeyWindow : -1);
            KGLogKeyboardState("hostfield", field);
            {
                unsigned long before = KGKeyboardWillShowCount();
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)),
                               dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                    if (KGKeyboardWillShowCount() == before) {
                        GUI_LOG("ui-probe hostfield: no willShow 2.5s after focus; dumping threads");
                        extern void dump_threads_pc(void);
                        dump_threads_pc();
                    }
                });
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                BOOL keyboardWindow = NO;
                for (UIWindow *w in UIApplication.sharedApplication.windows)
                    if ([NSStringFromClass(w.class) containsString:@"Keyboard"]) keyboardWindow = YES;
                GUI_LOG("ui-probe hostfield after first=%d keyboardWindow=%d willShow=%lu didShow=%lu",
                        field.isFirstResponder, keyboardWindow, KGKeyboardWillShowCount(), KGKeyboardDidShowCount());
                KGLogKeyboardState("hostfield+1.5s", field);
            });
        } else if ([action isEqualToString:@"scenediag"]) {
            // P0: keyboard scene delegate + UIKeyboardImpl state + fb-call symbolication.
            SEL kbdSel = NSSelectorFromString(@"_keyboardSceneDelegate");
            id kbd = nil;
            BOOL kbdResponds = [g_hostScene respondsToSelector:kbdSel];
            if (kbdResponds) kbd = ((id (*)(id, SEL))objc_msgSend)(g_hostScene, kbdSel);
            Class impl = NSClassFromString(@"UIKeyboardImpl");
            id active = impl ? ((id (*)(id, SEL))objc_msgSend)(impl, NSSelectorFromString(@"activeInstance")) : nil;
            BOOL visible = NO, onScreen = NO;
            if (active) {
                if ([active respondsToSelector:NSSelectorFromString(@"isVisible")])
                    visible = ((BOOL (*)(id, SEL))objc_msgSend)(active, NSSelectorFromString(@"isVisible"));
                if ([active respondsToSelector:NSSelectorFromString(@"isOnScreen")])
                    onScreen = ((BOOL (*)(id, SEL))objc_msgSend)(active, NSSelectorFromString(@"isOnScreen"));
            }
            Dl_info info = {};
            const char *symbol = "?";
            if (dladdr((const void *)UIApplicationMain, &info) && info.dli_fbase) {
                void *target = (void *)((uintptr_t)info.dli_fbase + 0x6a0940);
                Dl_info targetInfo = {};
                if (dladdr(target, &targetInfo) && targetInfo.dli_sname) symbol = targetInfo.dli_sname;
                GUI_LOG("ui-probe scenediag fb-call=%p image=%s symbol=%s", target,
                        info.dli_fname ? strrchr(info.dli_fname, '/') + 1 : "?", symbol);
            }
            GUI_LOG("ui-probe scenediag sceneKbdSel=%d delegate=%s implActive=%p visible=%d onScreen=%d",
                    kbdResponds, kbd ? class_getName([kbd class]) : "nil", active, visible, onScreen);
        } else if ([action isEqualToString:@"synthfield"]) {
            // Does the system keyboard show for a text field inside the guest window at all?
            UITextField *field = [[UITextField alloc] initWithFrame:CGRectMake(40, 260, 300, 40)];
            field.placeholder = @"probe";
            field.backgroundColor = [UIColor whiteColor];
            [g_guestWindow.rootViewController.view addSubview:field];
            BOOL ok = [field becomeFirstResponder];
            UIWindowScene *scene = g_guestWindow.windowScene;
            GUI_LOG("ui-probe synthfield accepted=%d first=%d sceneWindows=%lu guestWinInScene=%d",
                    ok, field.isFirstResponder, (unsigned long)scene.windows.count,
                    (int)[scene.windows containsObject:g_guestWindow]);
            if (field.isFirstResponder) {
                ((void (*)(id, SEL, id))objc_msgSend)(field, @selector(insertText:), @"abc");
                GUI_LOG("ui-probe synthfield insertText text=%s", field.text.UTF8String ?: "(nil)");
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                UIApplication *app2 = [UIApplication sharedApplication];
                BOOL keyboardWindow = NO;
                for (UIWindow *w in scene.windows)
                    if ([NSStringFromClass(w.class) containsString:@"Keyboard"]) keyboardWindow = YES;
                GUI_LOG("ui-probe synthfield after first=%d sceneWindows=%lu keyboardWindow=%d willShow=%lu didShow=%lu keyWindow=%s",
                        field.isFirstResponder, (unsigned long)scene.windows.count, keyboardWindow,
                        KGKeyboardWillShowCount(), KGKeyboardDidShowCount(),
                        app2.keyWindow ? class_getName(app2.keyWindow.class) : "nil");
            });
        } else if ([action isEqualToString:@"keyboard"]) {
            UIView *input = KGFindGuestTerminalKeyInput(g_guestWindow, 0);
            BOOL result = [input becomeFirstResponder];
            GUI_LOG("ui-probe keyboard input=%s accepted=%d first=%d",
                    input ? class_getName(input.class) : "nil", result, input.isFirstResponder);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                [input reloadInputViews];
                UIApplication *app = [UIApplication sharedApplication];
                NSMutableString *winList = [NSMutableString string];
                for (UIWindow *w in app.windows) {
                    [winList appendFormat:@" %@@%.0f%@", NSStringFromClass(w.class), (double)w.windowLevel,
                        w.isKeyWindow ? @"(key)" : @""];
                }
                GUI_LOG("keyboard-diag appState=%ld sceneState=%ld guestVis=%d sceneDel=%d keyWindow=%s windows:%@",
                        (long)app.applicationState,
                        (long)(g_hostScene ? g_hostScene.activationState : -1),
                        (int)g_guestVisible, g_guestSceneDelegate != nil,
                        app.keyWindow ? class_getName(app.keyWindow.class) : "nil", winList);
                Class impl = NSClassFromString(@"UIKeyboardImpl");
                GUI_LOG("keyboard-diag UIKeyboardImpl class=%p alt=%p", impl,
                        NSClassFromString(@"_UIKeyboardImpl"));
                id kbd = nil;
                if ([g_hostScene respondsToSelector:NSSelectorFromString(@"_keyboardSceneDelegate")])
                    kbd = ((id (*)(id, SEL))objc_msgSend)(g_hostScene, NSSelectorFromString(@"_keyboardSceneDelegate"));
                GUI_LOG("keyboard-diag sceneKeyboardDelegate=%s inputWindow=%s",
                        kbd ? class_getName([kbd class]) : "nil",
                        input.window ? class_getName(input.window.class) : "nil");
                id active = impl ? ((id (*)(id, SEL))objc_msgSend)(impl, NSSelectorFromString(@"activeInstance")) : nil;
                if (active) {
                    BOOL visible = NO;
                    if ([active respondsToSelector:NSSelectorFromString(@"isVisible")])
                        visible = ((BOOL (*)(id, SEL))objc_msgSend)(active, NSSelectorFromString(@"isVisible"));
                    BOOL onScreen = NO;
                    if ([active respondsToSelector:NSSelectorFromString(@"isOnScreen")])
                        onScreen = ((BOOL (*)(id, SEL))objc_msgSend)(active, NSSelectorFromString(@"isOnScreen"));
                    GUI_LOG("keyboard-diag UIKeyboardImpl=%p isVisible=%d isOnScreen=%d", active, visible, onScreen);
                } else {
                    GUI_LOG("keyboard-diag UIKeyboardImpl activeInstance unavailable");
                }
                [input becomeFirstResponder];
            });
        }
        GUI_LOG("ui-probe action=%s return", action.UTF8String);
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
    if (g_guestVisible && g_guestWindow && w.count && [w containsObject:g_guestWindow] && w.firstObject != g_guestWindow) {
        NSMutableArray *m = [w mutableCopy];
        [m removeObject:g_guestWindow];
        [m insertObject:g_guestWindow atIndex:0];
        return m;
    }
    return w;
}
static void KGInstallWindowsOrderHook(void) {
    if (KGRGetenv("KAGURA_NO_WINDOWS_HOOK")) {
        GUI_LOG("windows-hook: disabled by env (iOS 27 scene-focus live test)");
        return;
    }
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // Same Swift-subclass caveat as applicationState: swizzle the live class.
        Class appClass = [[UIApplication sharedApplication] class];
        Method m = class_getInstanceMethod(appClass, @selector(windows));
        if (m) { o_app_windows = method_getImplementation(m); method_setImplementation(m, (IMP)h_app_windows); }
        GUI_LOG("windows-hook: installed=%d on %s", m != NULL, class_getName(appClass));
    });
}

// Touch-routing diagnostics: where do real taps actually land while the guest UI is up?
static IMP o_sendEvent;
static UIView *KGFindFirstTextInput(UIView *view, NSUInteger depth) {
    if (!view || depth > 40) return nil;
    if ([view isKindOfClass:UITextField.class] || [view isKindOfClass:UITextView.class])
        return view;
    for (UIView *child in view.subviews) {
        UIView *found = KGFindFirstTextInput(child, depth + 1);
        if (found) return found;
    }
    return nil;
}

// Current text target for the host keyboard: the active first responder only. When no
// responder is focused the key press is dropped (with one log line) — the previous
// "first text field found in the hierarchy" fallback caused misdirected input.
static UIView *KGFindGuestKeyboardTarget(void) {
    UIView *responder = nil;
    SEL frSel = NSSelectorFromString(@"_firstResponder");
    for (UIWindow *w in UIApplication.sharedApplication.windows) {
        if (![w respondsToSelector:frSel]) continue;
        id fr = ((id (*)(id, SEL))objc_msgSend)(w, frSel);
        if ([fr isKindOfClass:UIView.class]) { responder = fr; break; }
    }
    if (!responder && g_guestWindow && [g_guestWindow respondsToSelector:frSel]) {
        id fr = ((id (*)(id, SEL))objc_msgSend)(g_guestWindow, frSel);
        if ([fr isKindOfClass:UIView.class]) responder = fr;
    }
    if (!responder) return nil;
    for (UIView *v = responder; v; v = v.superview)
        if (v == g_guestWindow) return responder;
    if (responder.window == g_guestWindow) return responder;
    return nil;
}

// Capability check for the terminal key input. NewTerm's class name is the one temporary
// exception allowed by the design doc; keep it isolated here.
static BOOL KGIsTerminalKeyInput(UIView *view) {
    const char *name = view ? class_getName(view.class) : "";
    return name && strstr(name, "TerminalKeyInput") != NULL;
}

// Keyboard input target for the host keyboard: the focused guest responder if any, else
// NewTerm's custom key input.
static UIView *KGGuestKeyboardInputTarget(void) {
    UIView *target = KGFindGuestKeyboardTarget();
    if (target) return target;
    return g_guestWindow ? KGFindGuestTerminalKeyInput(g_guestWindow, 0) : nil;
}

static UIView *KGFindGuestTerminalKeyInput(UIView *view, NSUInteger depth) {
    if (!view || depth > 40) return nil;
    const char *name = class_getName(view.class);
    if (name && strstr(name, "TerminalKeyInput") && [view respondsToSelector:@selector(becomeFirstResponder)])
        return view;
    for (UIView *child in view.subviews) {
        UIView *found = KGFindGuestTerminalKeyInput(child, depth + 1);
        if (found) return found;
    }
    return nil;
}

// Diagnostic only: find the terminal view and its terminal's cols/rows so the fake PTY
// can report the same window size the emulator is actually rendering.
static void KGDumpGuestViewRec(UIView *view, NSUInteger depth) {
    if (!view || depth > 30) return;
    const char *name = class_getName(view.class) ?: "";
    BOOL interesting = strstr(name, "Terminal") || strstr(name, "TextView") ||
                       strstr(name, "ScrollView") || strstr(name, "Font");
    if (interesting) {
        CGRect b = view.bounds;
        GUI_LOG("view[%lu] %s frame=(%.0f,%.0f %.0fx%.0f) bounds=%.0fx%.0f",
                (unsigned long)depth, name, view.frame.origin.x, view.frame.origin.y,
                view.frame.size.width, view.frame.size.height, b.size.width, b.size.height);
        SEL fontSel = NSSelectorFromString(@"font");
        if ([view respondsToSelector:fontSel]) {
            id font = ((id (*)(id, SEL))objc_msgSend)(view, fontSel);
            GUI_LOG("  font=%s", font ? [font description].UTF8String : "nil");
        }
        for (NSString *selName in @[@"terminal", @"getTerminal"]) {
            SEL sel = NSSelectorFromString(selName);
            if (![view respondsToSelector:sel]) continue;
            id terminal = ((id (*)(id, SEL))objc_msgSend)(view, sel);
            GUI_LOG("  %s -> %s", selName.UTF8String,
                    terminal ? class_getName([terminal class]) : "nil");
            for (NSString *prop in @[@"cols", @"rows"]) {
                SEL ps = NSSelectorFromString(prop);
                if (!terminal || ![terminal respondsToSelector:ps]) continue;
                NSMethodSignature *sig = [terminal methodSignatureForSelector:ps];
                const char *ret = sig ? sig.methodReturnType : "";
                if (ret && (ret[0] == 'q' || ret[0] == 'Q' || ret[0] == 'i' || ret[0] == 'I')) {
                    long long value = ((long long (*)(id, SEL))objc_msgSend)(terminal, ps);
                    GUI_LOG("    %s -> %lld", prop.UTF8String, value);
                }
            }
        }
        for (NSString *prop in @[@"cols", @"rows"]) {
            SEL ps = NSSelectorFromString(prop);
            if (![view respondsToSelector:ps]) continue;
            NSMethodSignature *sig = [view methodSignatureForSelector:ps];
            const char *ret = sig ? sig.methodReturnType : "";
            if (ret && (ret[0] == 'q' || ret[0] == 'Q' || ret[0] == 'i' || ret[0] == 'I')) {
                long long value = ((long long (*)(id, SEL))objc_msgSend)(view, ps);
                GUI_LOG("  %s -> %lld", prop.UTF8String, value);
            }
        }
    }
    for (UIView *child in view.subviews) KGDumpGuestViewRec(child, depth + 1);
}

// Text-only walk: Sileo's package list is a table of cells whose titles are the only evidence
// that the refresh produced data, so log the strings the guest actually renders.
static void KGDumpGuestViewText(UIView *view, NSUInteger depth, int *budget) {
    if (!view || depth > 40 || *budget <= 0) return;
    for (NSString *selName in @[@"text", @"attributedText", @"accessibilityLabel", @"placeholder"]) {
        SEL sel = NSSelectorFromString(selName);
        if (![view respondsToSelector:sel]) continue;
        NSMethodSignature *sig = [view methodSignatureForSelector:sel];
        const char *ret = sig ? sig.methodReturnType : "";
        if (!ret || ret[0] != '@') continue;
        id value = ((id (*)(id, SEL))objc_msgSend)(view, sel);
        NSString *string = nil;
        if ([value isKindOfClass:NSString.class]) string = value;
        else if ([value isKindOfClass:NSAttributedString.class]) string = ((NSAttributedString *)value).string;
        if (!string.length) continue;
        (*budget)--;
        GUI_LOG("text[%lu] %s %s: %s", (unsigned long)depth, class_getName(view.class),
                selName.UTF8String, string.UTF8String);
    }
    for (UIView *sub in view.subviews) KGDumpGuestViewText(sub, depth + 1, budget);
}

static void KGDumpGuestViewTree(UIView *root) {
    GUI_LOG("viewdump: begin root=%s", root ? class_getName(root.class) : "nil");
    KGDumpGuestViewRec(root, 0);
    GUI_LOG("viewdump: end");
}

static void h_sendEvent(UIApplication *self, SEL _cmd, UIEvent *event) {
    if (KGRGetenv("KAGURA_TOUCH_DEBUG")) {
        static int sCount = 0;
        for (UITouch *t in event.allTouches) {
            if (t.phase != UITouchPhaseBegan) continue;
            sCount++;
            if (sCount > 400) break;
            UIWindow *tw = t.window;
            UIView *tv = t.view;
            GUI_LOG("touch: win=%s(%p) view=%s keyWin==guest?%d guestUp=%d appActive=%ld",
                    tw ? NSStringFromClass(tw.class).UTF8String : "(nil)", tw,
                    tv ? NSStringFromClass(tv.class).UTF8String : "(nil)",
                    [UIApplication sharedApplication].keyWindow == g_guestWindow, g_guestVisible,
                    (long)[UIApplication sharedApplication].applicationState);
            {
                CGPoint p = [t locationInView:nil];
                GUI_LOG("touch: point=%.0f,%.0f", p.x, p.y);
                if (KGRGetenv("KAGURA_POPUP_DUMP")) {
                    static int sPopDumps = 0;
                    if (sPopDumps < 4 && KGFindPopupBarView(g_guestWindow)) { sPopDumps++; KGPopupDiagnose(p); }
                }
                int depth = 0;
                for (UIView *v = tv; v && depth < 14; v = v.superview, depth++) {
                    GUI_LOG("  touch chain[%d] %s frame=%.0f,%.0f,%.0f,%.0f hidden=%d alpha=%.2f ui=%d",
                            depth, class_getName(v.class),
                            v.frame.origin.x, v.frame.origin.y, v.frame.size.width, v.frame.size.height,
                            (int)v.hidden, (double)v.alpha, (int)v.userInteractionEnabled);
                }
                static int sWinDump = 0;
                if (sWinDump++ < 3) {
                    for (UIWindow *w in [UIApplication sharedApplication].windows) {
                        GUI_LOG("  window %s level=%.0f hidden=%d frame=%.0f,%.0f,%.0f,%.0f root=%s",
                                class_getName(w.class), (double)w.windowLevel, (int)w.hidden,
                                w.frame.origin.x, w.frame.origin.y, w.frame.size.width, w.frame.size.height,
                                w.rootViewController ? class_getName(w.rootViewController.class) : "nil");
                    }
                }
            }
        }
    }
    @try {
        if (o_sendEvent) ((void (*)(id, SEL, id))o_sendEvent)(self, _cmd, event);
    } @catch (NSException *exception) {
        GUI_LOG("[sendEvent] caught %s: %s", exception.name.UTF8String, exception.reason.UTF8String);
        GUI_LOG("[sendEvent] stack=%s", [[exception.callStackSymbols componentsJoinedByString:@" | "] UTF8String]);
    }

    // NewTerm's terminal canvas receives taps, but its own focus path does not reach the host
    // keyboard. Route canvas taps to the terminal key input, and the toolbar's key icon to the
    // keyboard toggle. Guest text fields (Sileo etc.) are handled by the becomeFirstResponder
    // hook — no focus is forced from here.
    if (!KGRGetenv("KAGURA_UI_BASELINE") && g_guestVisible && g_guestWindow) {
        for (UITouch *touch in event.allTouches) {
            if (touch.phase != UITouchPhaseEnded || touch.window != g_guestWindow) continue;
            NSString *hitClass = touch.view ? NSStringFromClass(touch.view.class) : @"";
            CGPoint point = [touch locationInView:g_guestWindow];
            BOOL terminalCanvas = [hitClass containsString:@"DrawingView"] ||
                                  [hitClass containsString:@"Terminal"] ||
                                  [hitClass containsString:@"HostingScrollView"];
            BOOL keyboardButton = g_guestSceneDelegate && point.y < 90.0 &&
                                  point.x > g_guestWindow.bounds.size.width * 0.70 &&
                                  point.x < g_guestWindow.bounds.size.width * 0.78;
            if (keyboardButton) {
                // Toggle the host keyboard instead of relying on the system one (the scene has
                // no keyboard scene delegate and the show request wedges the main thread).
                KGGuestKeyboardToggle();
                continue;
            }
            if (!terminalCanvas) continue;
            UIView *input = KGFindGuestTerminalKeyInput(g_guestWindow, 0);
            if (input) {
                BOOL became = [input becomeFirstResponder];
                KGGuestKeyboardPrepare();
                g_kbdWindow.hidden = NO;
                KGGuestKeyboardApplyInset(YES);
                GUI_LOG("terminal keyboard focus source=canvas input=%s result=%d firstResponder=%d",
                        class_getName(input.class), became, input.isFirstResponder);
            } else if (KGRGetenv("KAGURA_TOUCH_DEBUG")) {
                GUI_LOG("terminal keyboard focus requested but TerminalKeyInput not found");
            }
        }
    }
}
// ---------------------------------------------------------------------------------------------
// Main-thread stall watchdog
//
// The queue popup can end up painted but deaf. A background timer pokes the main queue and dumps
// every thread's pc once the main thread has not answered for a while, which tells a blocked main
// thread apart from a touch that was delivered to the wrong view.
// ---------------------------------------------------------------------------------------------
static volatile int g_mtTicks;
static int g_mtLastSeen = -1;
static int g_mtStalled = 0;
void KGInstallMainThreadStallWatchdog(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        GUI_LOG("mtwatchdog: installed");
        dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                                     dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
        dispatch_source_set_timer(t, DISPATCH_TIME_NOW, 2ull * NSEC_PER_SEC, 500ull * NSEC_PER_MSEC);
        dispatch_source_set_event_handler(t, ^{
            int seen = g_mtTicks;
            if (seen == g_mtLastSeen) {
                g_mtStalled += 2;
                if (g_mtStalled == 8) {
                    GUI_LOG("mtwatchdog: main thread has not run for %ds; dumping threads", g_mtStalled);
                    extern void dump_threads_pc(void);
                    dump_threads_pc();
                }
            } else {
                if (g_mtStalled >= 8) GUI_LOG("mtwatchdog: main thread resumed after %ds", g_mtStalled);
                g_mtLastSeen = seen;
                g_mtStalled = 0;
            }
            dispatch_async(dispatch_get_main_queue(), ^{ g_mtTicks++; });
        });
        dispatch_resume(t);
    });
}

void KGInstallTouchDebugHook(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method m = class_getInstanceMethod([UIApplication class], @selector(sendEvent:));
        if (m) { o_sendEvent = method_getImplementation(m); method_setImplementation(m, (IMP)h_sendEvent); }
        GUI_LOG("touch-debug: sendEvent hook installed=%d", m != NULL);
    });
}
// ---------------------------------------------------------------------------------------------
// Launch placeholder
//
// The guest load (dlopen + bundle load) blocks the main thread for about a second. Showing the app
// icon on an opaque window first makes the wait look like iOS's launch image instead of a freeze.
// ---------------------------------------------------------------------------------------------
static UIImage *KGRenderIconImage(UIView *iconView) {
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

static void KGShowLaunchPlaceholder(UIWindowScene *scene, UIImage *icon, NSString *name) {
    KGPreparePlaceholderWindow();
    if (!g_launchWindow) return;
    if (scene && !g_launchWindow.windowScene) g_launchWindow.windowScene = scene;
    g_launchIconImageView.image = icon;
    g_launchIconImageView.hidden = (icon == nil);
    g_launchLabel.text = name.length ? name : KGLocalizedText(@"Launching…", nil);
    [g_launchSpinner startAnimating];
    g_launchWindow.alpha = 1.0;
    g_launchWindow.hidden = NO;
    GUI_LOG("placeholder: shown (%s)", (name ?: @"-").UTF8String);
}

static void KGHideLaunchPlaceholder(void) {
    if (!g_launchWindow || g_launchWindow.hidden) return;
    [g_launchSpinner stopAnimating];
    g_launchWindow.hidden = YES;
    GUI_LOG("placeholder: hidden");
}

void KGGuestInProcLaunchOrResume(UIWindowScene *scene, UIWindow *homeWindow, UIView *iconView);

// A sheet with a list of installed apps (the user asked for a list, not cards).
@interface KGAppListViewController : UIViewController <UITableViewDataSource, UITableViewDelegate, UIAdaptivePresentationControllerDelegate>
@property (nonatomic, strong) NSArray<NSDictionary *> *apps;
@end

@implementation KGAppListViewController
- (NSArray<NSDictionary *> *)loadApps {
    NSMutableArray *result = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSFileManager *fm = NSFileManager.defaultManager;
    extern char g_sbhHostHome[1024];
    NSString *home = g_sbhHostHome[0] ? [NSString stringWithUTF8String:g_sbhHostHome] : NSHomeDirectory();
    NSArray *dirs = @[
        [home stringByAppendingPathComponent:@"Documents/Applications"],
        [home stringByAppendingPathComponent:@"Documents/bindfs/var/jb/Applications"],
        [home stringByAppendingPathComponent:@"Documents/bindfs/Applications"],
    ];
    for (NSString *dir in dirs) {
        for (NSString *entry in [fm contentsOfDirectoryAtPath:dir error:nil]) {
            if (![entry.pathExtension.lowercaseString isEqualToString:@"app"]) continue;
            NSString *path = [dir stringByAppendingPathComponent:entry];
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                [path stringByAppendingPathComponent:@"Info.plist"]];
            NSString *bundleID = info[@"CFBundleIdentifier"];
            if (![bundleID isKindOfClass:NSString.class] || !bundleID.length || [seen containsObject:bundleID]) continue;
            [seen addObject:bundleID];
            NSString *display = info[@"CFBundleDisplayName"];
            if (![display isKindOfClass:NSString.class] || !display.length) display = info[@"CFBundleName"];
            if (![display isKindOfClass:NSString.class] || !display.length) display = entry.stringByDeletingPathExtension;
            NSString *container = [NSString stringWithFormat:@"%@Data", entry.stringByDeletingPathExtension];
            NSDictionary *lc = [NSDictionary dictionaryWithContentsOfFile:
                [path stringByAppendingPathComponent:@"LCAppInfo.plist"]];
            if ([lc[@"LCDataUUID"] isKindOfClass:NSString.class] && [lc[@"LCDataUUID"] length])
                container = lc[@"LCDataUUID"];
            if ([bundleID hasSuffix:@"SileoStore"]) container = @"SileoData";
            [result addObject:@{@"app": entry, @"bundle": bundleID, @"name": display, @"container": container}];
        }
    }
    [result sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] caseInsensitiveCompare:b[@"name"]];
    }];
    if (!result.count && g_loadedAppName) {
        [result addObject:@{@"app": g_loadedAppName, @"bundle": @"current", @"name": g_guestDisplayName,
                            @"container": g_loadedContainer ?: @"SileoData"}];
    }
    GUI_LOG("switcher: discovered %lu apps", (unsigned long)result.count);
    return result;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"App Switcher";
    const char *backend = getenv("KAGURA_GUEST_BACKEND");
    BOOL apex = !backend || (strcmp(backend, "inproc") != 0 && strcmp(backend, "legacy-inproc") != 0);
    NSArray *sessions = apex ? [[KGGuestHost shared] sessions] : nil;
    self.apps = apex ? (sessions ?: @[]) : [self loadApps];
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
- (void)done { KGHideAppSwitcher(); }
- (void)presentationControllerDidDismiss:(UIPresentationController *)presentationController {
    if (presentationController.presentedViewController == self.navigationController) {
        g_switcherWindow.hidden = YES;
        GUI_LOG("switcher: interactively dismissed");
    }
}

- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)section {
    return self.apps.count;
}
- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *ident = @"app";
    UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:ident];
    if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:ident];
    NSDictionary *app = self.apps[indexPath.row];
    cell.imageView.image = [UIImage systemImageNamed:@"app.fill"];
    cell.imageView.layer.cornerRadius = 12.0;
    cell.imageView.layer.cornerCurve = kCACornerCurveContinuous;
    cell.imageView.clipsToBounds = YES;
    cell.textLabel.text = app[@"name"];
    NSString *state = app[@"state"];
    BOOL running = [state isEqual:@"running"] || [state isEqual:@"launching"];
    cell.detailTextLabel.text = state.length ? (running ? KGLocalizedText(@"Running", nil) : KGLocalizedText(@"Stopped", nil)) : app[@"bundle"];
    cell.detailTextLabel.textColor = running ? [UIColor systemGreenColor] : [UIColor secondaryLabelColor];
    if (app[@"snapshot"] && [app[@"snapshot"] isKindOfClass:UIImage.class]) cell.imageView.image = app[@"snapshot"];
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    return cell;
}
- (NSString *)tableView:(UITableView *)tv titleForHeaderInSection:(NSInteger)section {
    return KGLocalizedText(@"Tap to switch, swipe left to quit", nil);
}
- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tv deselectRowAtIndexPath:indexPath animated:YES];
    NSDictionary *app = self.apps[indexPath.row];
    KGGuestUISetLaunchTarget([app[@"app"] UTF8String], [app[@"container"] UTF8String], [app[@"name"] UTF8String]);
    KGHideAppSwitcher();
    const char *backend = getenv("KAGURA_GUEST_BACKEND");
    BOOL apex = !backend || (strcmp(backend, "inproc") != 0 && strcmp(backend, "legacy-inproc") != 0);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        if (apex) {
            NSString *error = nil;
            BOOL ok = KGGuestHostLaunchCurrentTarget(g_hostScene, &error);
            GUI_LOG("switcher: apex launch ok=%d error=%s", ok, error.UTF8String ?: "-");
        } else {
            KGGuestInProcLaunchOrResume(g_hostScene, g_homeWindow, nil);
        }
    });
}
- (UISwipeActionsConfiguration *)tableView:(UITableView *)tv trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath {
    NSDictionary *app = self.apps[indexPath.row];
    UIContextualAction *close = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleDestructive
                                                                        title:KGLocalizedText(@"Quit", nil)
                                                                      handler:^(UIContextualAction *action, UIView *src, void (^completion)(BOOL)) {
        NSString *target = [NSString stringWithFormat:@"%@:%@", app[@"app"], app[@"container"]];
        void (^finish)(BOOL, NSString *) = ^(BOOL success, NSString *error) {
            if (!success) {
                completion(NO);
                UIAlertController *alert = [UIAlertController alertControllerWithTitle:KGLocalizedText(@"Could not quit the app", nil) message:error ?: KGLocalizedText(@"Try again.", nil) preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
                [self presentViewController:alert animated:YES completion:nil];
                return;
            }
            NSUInteger index = [self.apps indexOfObjectIdenticalTo:app];
            if (index != NSNotFound) {
                NSMutableArray *remaining = [self.apps mutableCopy];
                [remaining removeObjectAtIndex:index];
                self.apps = remaining;
                [tv deleteRowsAtIndexPaths:@[[NSIndexPath indexPathForRow:index inSection:0]] withRowAnimation:UITableViewRowAnimationAutomatic];
            }
            completion(YES);
        };
        if (app[@"state"]) [[KGGuestHost shared] terminateTarget:target completion:finish];
        else finish(YES, nil);
    }];
    return [UISwipeActionsConfiguration configurationWithActions:@[close]];
}
@end

void KGGuestUIShowAppSwitcherForTest(void);
void KGGuestUIShowAppSwitcherForTest(void) { KGGuestUIShowAppSwitcher(); }

static void KGGuestUIShowAppSwitcher(void) {
    [[KGGuestHost shared] captureGuestSnapshot];
    KGPrepareSwitcherWindow();
    UIWindow *w = g_switcherWindow;
    if (!w || !w.rootViewController) return;
    if (w.rootViewController.presentedViewController) return;   // already showing
    w.hidden = NO;
    w.alpha = 1.0;

    KGAppListViewController *list = [KGAppListViewController new];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:list];
    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    nav.presentationController.delegate = list;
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

static void KGHideAppSwitcher(void) {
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
// The bootstrap is deployed into the bindfs at <container>/Documents/bindfs/var/jb (the host maps
// /var/jb there for file APIs), and Sileo only sees it as a rootless bootstrap when
// /var/jb/.procursus_strapped exists - which the bindfs provides. Sileo then spawns its tools as
// /var/jb/usr/bin/dpkg etc. through posix_spawn, which the bindfs cannot intercept (a child process
// has no access to our hooks), so posix_spawn is rewritten here:
//   * /var/jb/<x> -> <bindfs root>/var/jb/<x>
//   * DPKG_ADMINDIR and PATH are pointed at the mapped prefix
//   * the "run as root" persona attributes are dropped (a sandboxed app cannot take uid 0; the
//     tools then run as the app user inside the container).
// ---------------------------------------------------------------------------------------------
extern const char *KGBindfsRoot(void);

static int (*o_posix_spawn)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                            const posix_spawnattr_t *, char *const[], char *const[]);

static int h_posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fileActions,
                         const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    const char *root = KGBindfsRoot();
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

extern void *KGSym(const char *name);
extern void litehook_rebind_symbol(const mach_header_u *targetHeader, void *replacee, void *replacement,
                                   bool (*exceptionFilter)(const mach_header_u *header));

static void KGInstallSpawnHook(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // The posix_spawn interception moved into KGExecBridge: it does the bindfs path
        // mapping, the env injection, the root-persona drop, AND the in-process dispatch for
        // registered tool dylibs (the sandbox denies real posix_spawn entirely, so every
        // spawn must be handled here).
        KGExecBridgeStart();
        // apt-get/apt ship as in-process dylibs; register them once the bridge is live so
        // Sileo's spawns (and the terminal's) run them here instead of a denied posix_spawn.
        KGAPTPayloadInstall();
    });
}

// ---------------------------------------------------------------------------------------------
// Entry point used by the host (SpringBoard replica icon tap)
// ---------------------------------------------------------------------------------------------
void KGGuestInProcLaunchOrResume(UIWindowScene *scene, UIWindow *homeWindow, UIView *iconView) {
    KGGuestUISetHomeWindow(homeWindow);
    BOOL sameTarget = g_loadedAppName && [g_loadedAppName isEqualToString:g_targetAppName] &&
                      [g_loadedContainer isEqualToString:g_targetContainer];
    if (KGGuestUIIsRunning() && sameTarget) {
        GUI_LOG("tap: resuming in-process guest (icon=%s)", iconView ? class_getName([iconView class]) : "-");
        g_guestBackgrounded = NO;
        KGAnimateGuestIn(scene, iconView);
        return;
    }
    if (KGGuestUIIsRunning()) {
        // Only one guest can own the process-wide UIApplication/NSBundle at a time.
        // Loading a second app in this process leaves the first app's classes/globals
        // behind and can crash. Refuse the switch until the next launch.
        GUI_LOG("tap: refusing in-process switch %s -> %s (restart required)",
                g_loadedAppName.UTF8String ?: "-", g_targetAppName.UTF8String);
        KGShowSwitchRestartAlert();
        return;
    }
    extern int KGRunGuestAppUI(const char *appName, const char *containerUUID, int argc, char *argv[]);
    GUI_LOG("tap: loading guest in-process (icon=%s)", iconView ? class_getName([iconView class]) : "-");
    g_launchIconView = iconView;
    g_guestBackgrounded = NO;
    g_guestIconImage = KGRenderIconImage(iconView);
    if (iconView) {
        [UIView animateWithDuration:0.12 animations:^{ iconView.transform = CGAffineTransformMakeScale(0.88, 0.88); }];
    }
    // Opaque launch placeholder: the load below blocks the main thread, so show the icon (like iOS's
    // launch image) instead of a frozen screen.
    KGShowLaunchPlaceholder(scene, g_guestIconImage, g_guestDisplayName);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.16 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        int rc = KGRunGuestAppUI(g_targetAppName.UTF8String, g_targetContainer.UTF8String, 1, NULL);
        GUI_LOG("tap: KGRunGuestAppUI returned %d (running=%d)", rc, KGGuestUIIsRunning());
        if (KGGuestUIIsRunning()) {
            g_loadedAppName = g_targetAppName;
            g_loadedContainer = g_targetContainer;
            static BOOL switchScheduled = NO;
            const char *switchTarget = KGRGetenv("KAGURA_GUEST_SWITCH");
            if (switchTarget && switchTarget[0] && !switchScheduled) {
                switchScheduled = YES;
                NSString *spec = @(switchTarget);
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    NSArray *parts = [spec componentsSeparatedByString:@":"];
                    if (parts.count >= 1)
                        KGGuestUISetLaunchTarget([parts[0] UTF8String],
                            parts.count > 1 ? [parts[1] UTF8String] : NULL,
                            parts.count > 2 ? [parts[2] UTF8String] : NULL);
                    KGGuestInProcLaunchOrResume(g_hostScene, g_homeWindow, nil);
                });
            }
        } else {
            KGHideLaunchPlaceholder();
            if (iconView) [UIView animateWithDuration:0.2 animations:^{ iconView.transform = CGAffineTransformIdentity; }];
        }
    });
}
