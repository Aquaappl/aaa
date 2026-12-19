// Escapist's SpringBoard — the status bar.
//
// iOS's SpringBoard draws the status bar itself (UIKit's UIStatusBar_Modern, which status-bar tweaks
// hook: _UIStatusBarStringView, _UIStatusBarBatteryView and the like), over the home screen and over
// apps. Escapist used to leave it to iOS (the status bar of Escapist's own window), where no tweak can
// reach. Now this SpringBoard makes a UIStatusBar_Modern, as iOS's does, and hands its layers to
// Escapist through a remote CAContext; Escapist shows them with a CALayerHost above everything and
// hides iOS's bar.
//
// What the bar shows (time, signal, Wi-Fi, battery) is what UIKit gives every app (UIStatusBarServer),
// read locally or supplied by the host. Escapist is told the context only once data has come,
// so a bar that stays empty never takes iOS's place.
//
// Escapist sends the colour the app in front asks for and the height of iOS's bar through the state
// of the Darwin notification EK_NOTE_STATUSBAR (EK_SB_STATE_*).
#import "SpringBoard.h"
#import "../Shared/EKStatusData.h"
#import <objc/message.h>
#import <dlfcn.h>
#include "../Shared/EKProtocol.h"
#include <notify.h>

#define SBLog(fmt, ...) NSLog(@"SpringBoard: " fmt, ##__VA_ARGS__)

static UIWindow *gWindow;
static UIView *gBar;
static id gContext;          // CAContext
static CALayer *gRoot;
static NSTimer *gTimer;
static BOOL gReported;
static int gTries;
static int gToken;
static uint64_t gState;

/// Set while the bar is being made and its first data awaited; if SpringBoard dies in between, the
/// next start leaves the bar out (iOS's stays) rather than dying again.
static NSString *SBStatusBarGuardPath(void)
{
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/SpringBoard/StatusBarStarting"];
}

static void SBStatusBarGuardClear(void)
{
    [NSFileManager.defaultManager removeItemAtPath:SBStatusBarGuardPath() error:nil];
}

static id SBSend(id obj, NSString *sel)
{
    SEL s = NSSelectorFromString(sel);
    if (!obj || ![obj respondsToSelector:s]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(obj, s);
}

static id SBKey(id obj, NSString *key)
{
    @try { return [obj valueForKey:key]; } @catch (__unused NSException *e) { return nil; }
}

static CGFloat SBStatusBarHeight(UIWindowScene *scene)
{
    CGFloat h = (CGFloat)((gState >> EK_SB_STATE_HEIGHT_SHIFT) & 0xffff) / 4;
    if (h < 1) h = scene.statusBarManager.statusBarFrame.size.height;
    if (h < 1) h = scene.windows.firstObject.safeAreaInsets.top;
    if (h < 1) h = 44;
    return h;
}

// UIKit may supply the time directly to the time item. Accept only its own attached,
// visible labels, never an arbitrary string that happens to look like a clock.
static NSString *SBRenderedTime(UIView *inner)
{
    NSDictionary *items = EKStatusObject(inner, @"items");
    if (![items isKindOfClass:NSDictionary.class]) return nil;
    for (id item in items.allValues) {
        if (![item isKindOfClass:NSClassFromString(@"_UIStatusBarTimeItem")]) continue;
        for (NSString *key in @[@"timeView", @"shortTimeView", @"pillTimeView"]) {
            UIView *view = EKStatusObject(item, key);
            if (![view isKindOfClass:UIView.class] || ![view isDescendantOfView:inner] || CGRectIsEmpty(view.bounds)) continue;
            UIView *v = view;
            while (v && !v.hidden && v.alpha > 0.01 && v != inner) v = v.superview;
            if (v != inner) continue;
            NSString *text = EKStatusObject(view, @"text");
            if ([text isKindOfClass:NSString.class] && text.length) return text;
        }
    }
    return nil;
}

/// The bar's data, as "time 9:41, battery 80" (nil while it has none).
static NSString *SBStatusBarDataSummary(void)
{
    id inner = SBSend(gBar, @"statusBar");   // _UIStatusBar
    id current = SBKey(inner, @"currentData");
    id aggregate = SBKey(inner, @"currentAggregatedData");
    NSString *t = EKStatusTime(current);
    NSString *source = @"current";
    if (!t) { t = EKStatusTime(aggregate); source = @"aggregate"; }
    if (!t) { t = SBRenderedTime(inner); source = @"time view"; }
    if (!t) return nil;
    id data = aggregate ?: current;
    NSMutableArray *parts = [NSMutableArray array];
    [parts addObject:[NSString stringWithFormat:@"time %@ (%@)", t, source]];
    id battery = SBKey(data, @"mainBatteryEntry");
    id cap = SBKey(battery, @"capacity");
    if (cap) [parts addObject:[NSString stringWithFormat:@"battery %@", cap]];
    if (SBKey(data, @"wifiEntry")) [parts addObject:@"wifi"];
    if (SBKey(data, @"cellularEntry")) [parts addObject:@"cellular"];
    return [parts componentsJoinedByString:@", "];
}

static void SBStatusBarApplyState(void)
{
    if (gBar == nil) return;
    UIWindowScene *scene = gWindow.windowScene;
    BOOL dark = (gState & EK_SB_STATE_STYLE_MASK) == EK_SB_STATE_DARK_TEXT;
    UIColor *color = dark ? UIColor.blackColor : UIColor.whiteColor;
    id inner = SBSend(gBar, @"statusBar");
    SEL setColor = NSSelectorFromString(@"setForegroundColor:");
    if ([inner respondsToSelector:setColor]) ((void (*)(id, SEL, id))objc_msgSend)(inner, setColor, color);
    gWindow.overrideUserInterfaceStyle = dark ? UIUserInterfaceStyleLight : UIUserInterfaceStyleDark;
    CGFloat w = scene.screen.bounds.size.width ?: UIScreen.mainScreen.bounds.size.width;
    CGFloat h = SBStatusBarHeight(scene);
    CGRect frame = CGRectMake(0, 0, w, h);
    if (!CGRectEqualToRect(gBar.frame, frame)) {
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        gWindow.frame = frame;
        gBar.frame = frame;
        gRoot.frame = frame;
        [CATransaction commit];
    }
}

static NSString *gRoute = @"UIKit";
static NSString *gGuestResult = @"untried", *gHostResult = @"untried";
static BOOL gWaiting, gUsingHost, gStopped, gHostHadTime;

static void SBRequestHostData(void)
{
    if (gWaiting) return;
    gWaiting = YES;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int err = 0;
        NSDictionary *r = [SBKernel call:EK_OP_SHELL request:@{@"action": @"statusbar-data"} error:&err];
        dispatch_async(dispatch_get_main_queue(), ^{
            gWaiting = NO;
            if (gStopped || (!gUsingHost && (gReported || SBStatusBarDataSummary()))) return;
            @try {
                NSData *bytes = r[@"data"];
                NSError *error = nil;
                Class cls = NSClassFromString(@"_UIStatusBarData");
                id data = bytes.length && cls ? [NSKeyedUnarchiver unarchivedObjectOfClass:cls fromData:bytes error:&error] : nil;
                // An empty snapshot must not replace a working clock.
                BOOL hasTime = EKStatusTime(data) != nil;
                BOOL applied = (!gReported || !gHostHadTime || hasTime) && EKStatusApply(gBar, data);
                gHostResult = [NSString stringWithFormat:@"%@ rpc=%d bytes=%lu error=%@/%ld applied=%d time=%d",
                               r[@"route"], err, (unsigned long)bytes.length, error.domain ?: r[@"error"], (long)error.code, applied, hasTime];
                if (applied) {
                    gHostHadTime = hasTime;
                    gUsingHost = SBStatusBarDataSummary() != nil;
                    gRoute = [@"host " stringByAppendingString:r[@"route"] ?: @"unknown"];
                }
            } @catch (NSException *e) { gHostResult = e.name; }
        });
    });
}

static void SBStatusBarTick(void)
{
    if (gStopped) return;
    gTries++;
    // UIKit can finish applying the previous host reply on the next run loop.
    if (!gUsingHost && [gRoute hasPrefix:@"host "] && SBStatusBarDataSummary()) gUsingHost = YES;
    @try {
        if (gTries == 1) {
            Class server = NSClassFromString(@"UIStatusBarServer");
            SBLog(@"status bar: getter=%d observer=%d callback=%d update=%d server+[%@] server-[%@] bar[%@]",
                  [server respondsToSelector:NSSelectorFromString(@"getStatusBarData")],
                  [server respondsToSelector:NSSelectorFromString(@"addObserver:")],
                  [gBar respondsToSelector:NSSelectorFromString(@"statusBarServer:didReceiveStatusBarData:withActions:")],
                  [gBar respondsToSelector:NSSelectorFromString(@"_updateWithData:force:")],
                  EKStatusMethods(object_getClass(server)), EKStatusMethods(server), EKStatusMethods([gBar class]));
        }
        if (!gUsingHost) {
            SEL force = NSSelectorFromString(@"forceUpdateData:");
            if ([gBar respondsToSelector:force]) ((void (*)(id, SEL, BOOL))objc_msgSend)(gBar, force, NO);
            if (!SBStatusBarDataSummary() || [gRoute hasPrefix:@"guest"]) {
                NSString *route = nil;
                id data = EKStatusRead(gBar, YES, &route);
                BOOL applied = EKStatusApply(gBar, data);
                gGuestResult = [NSString stringWithFormat:@"%@ %@ applied=%d", route, [data class], applied];
                if (applied || [route isEqualToString:@"server callback"]) gRoute = [@"guest " stringByAppendingString:route];
            }
        }
    } @catch (NSException *e) { gGuestResult = e.name; }
    NSString *summary = SBStatusBarDataSummary();
    if (!gReported && gTries == 2) {
        id inner = SBSend(gBar, @"statusBar");
        SBLog(@"status bar: guest current[%@] aggregate[%@]", EKStatusFields(SBKey(inner, @"currentData")),
              EKStatusFields(SBKey(inner, @"currentAggregatedData")));
    }
    if ((gUsingHost && (gReported || summary)) || (!summary && gTries >= 2 && gTries < 11)) SBRequestHostData();
    if (gReported) return;
    if (!summary && gTries < 11) return; // first tick is immediate
    SBStatusBarGuardClear();
    if (!summary) {
        id inner = SBSend(gBar, @"statusBar");
        SBLog(@"status bar: no time after 10s; guest=%@ host=%@ pending=%d current[%@] aggregate[%@]; iOS's bar stays",
              gGuestResult, gHostResult, gWaiting, EKStatusFields(SBKey(inner, @"currentData")), EKStatusFields(SBKey(inner, @"currentAggregatedData")));
        gStopped = YES;
        [gTimer invalidate];
        return;
    }
    [CATransaction flush];
    uint32_t cid = ((uint32_t (*)(id, SEL))objc_msgSend)(gContext, NSSelectorFromString(@"contextId"));
    int err = 0;
    [SBKernel call:EK_OP_SHELL request:@{ @"action": @"statusbar-context", @"id": @(cid), @"height": @(gBar.frame.size.height) } error:&err];
    gReported = YES;
    SBLog(@"status bar: %@ via %@ (%@), context %u, %.0f pt, handed to Escapist%@", NSStringFromClass([gBar class]), gRoute, summary, cid,
          gBar.frame.size.height, err ? [NSString stringWithFormat:@" — error %d", err] : @"");
}

void SBStatusBarStart(UIWindowScene *scene)
{
    if (gBar || scene == nil) return;
    Class cls = NSClassFromString(@"UIStatusBar_Modern");
    Class contextClass = NSClassFromString(@"CAContext");
    if (cls == Nil || contextClass == Nil) { SBLog(@"status bar: no UIStatusBar_Modern / CAContext; iOS's status bar stays"); return; }
    NSString *guard = SBStatusBarGuardPath();
    if ([NSFileManager.defaultManager fileExistsAtPath:guard]) {
        SBStatusBarGuardClear();   // the next start tries again
        SBLog(@"status bar: SpringBoard stopped while making it last time; iOS's status bar this time");
        return;
    }
    [NSFileManager.defaultManager createDirectoryAtPath:guard.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    [NSData.data writeToFile:guard atomically:NO];

    notify_register_dispatch(EK_NOTE_STATUSBAR, &gToken, dispatch_get_main_queue(), ^(int t) {
        notify_get_state(t, &gState);
        SBStatusBarApplyState();
    });
    notify_get_state(gToken, &gState);

    CGFloat w = scene.screen.bounds.size.width;
    CGFloat h = SBStatusBarHeight(scene);
    CGRect frame = CGRectMake(0, 0, w, h);
    gWindow = [[UIWindow alloc] initWithWindowScene:scene];
    gWindow.windowLevel = UIWindowLevelStatusBar;
    gWindow.userInteractionEnabled = NO;
    gWindow.backgroundColor = UIColor.clearColor;
    gWindow.frame = frame;
    gWindow.hidden = NO;
    @try {
        gBar = [(UIView *)[cls alloc] initWithFrame:frame];
    } @catch (NSException *e) {
        SBLog(@"status bar: UIStatusBar_Modern could not be made (%@); iOS's status bar stays", e.reason);
        gBar = nil;
        SBStatusBarGuardClear();
        return;
    }
    gBar.userInteractionEnabled = NO;
    [gWindow addSubview:gBar];

    // the bar's layers go into a context of their own, which Escapist hosts above the apps
    NSString *const *ignoresHitTest = (NSString *const *)dlsym(RTLD_DEFAULT, "kCAContextIgnoresHitTest");
    gContext = ((id (*)(id, SEL, id))objc_msgSend)(contextClass, NSSelectorFromString(@"remoteContextWithOptions:"),
                                                   ignoresHitTest ? @{ *ignoresHitTest : @YES } : @{});
    if (gContext == nil) { SBLog(@"status bar: no remote context; iOS's status bar stays"); SBStatusBarGuardClear(); return; }
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    gRoot = [CALayer layer];
    gRoot.frame = frame;
    ((void (*)(id, SEL, id))objc_msgSend)(gContext, NSSelectorFromString(@"setLayer:"), gRoot);
    [gRoot addSublayer:gBar.layer];
    [CATransaction commit];
    SBStatusBarApplyState();

    gTimer = [NSTimer scheduledTimerWithTimeInterval:1 repeats:YES block:^(NSTimer *t) { SBStatusBarTick(); }];
    SBStatusBarTick();
}
