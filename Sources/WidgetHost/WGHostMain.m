// EscapistWidgetHost: one app's widget extension, in a process of its own (an Escapist guest
// process the SpringBoard starts).
//
// SpringBoard starts one host per widget extension (WGHostConnection.m) and talks to it over
// pipes, one JSON object per line. The host loads the extension (WGRuntime) and draws each
// widget SpringBoard asks for in a UIWindow of its own (SwiftUI only draws in a window). The
// layer of the window's root view is moved into a Core Animation remote context, which
// SpringBoard shows with a CALayerHost: what SpringBoard shows is the widget itself, kept up to
// date by SwiftUI here (timers, progress), not a picture of it. Touches stay with SpringBoard,
// which sends taps here. The app's code never runs in SpringBoard: a crash ends this process.
//
// Requests (stdin)                                         Answers / events (stdout)
//   {op:list}                                                {op:widgets, list:[…], problem?}
//   {op:show, view, kind, family, w, h,                      {op:context, view, id}
//    scheme: light|dark, mode: fullColor|accented,           {op:drawn, view}
//    matrix?: [20 floats], visible}                          {op:failed, view, reason}
//   {op:visible, view, on}
//   {op:tap, view, x, y}                                     {op:tapped, view, result: button|link|none|app, …}
//                                                            {op:open, url}            (a link)
//   {op:hide, view}
//   {op:log, on}
//                                                            {op:ready, pid, blocked}  (at start)
//
//   blocked: this process cannot reach its files; every show then fails with the reason
//   "filesystem-sandbox".
//
//   EscapistWidgetHost <extension id> <app id> <app name> <app path> <extension path>
//                      <executable> <data container or "">
//
// Ends when SpringBoard closes the pipe, or after a minute without a widget to show.

#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <dlfcn.h>
#import <mach/mach_time.h>
#import <fcntl.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <unistd.h>
#import "WGRuntime.h"

static WGExtension *gExt;
static BOOL gBlocked;
static int gOut = STDOUT_FILENO; // the pipe to SpringBoard (stdout itself goes to stderr: see main)

#pragma mark - Talking to SpringBoard

static void WGSend(NSDictionary *message) {
    NSData *data = WGEncodeMessage(message);
    const uint8_t *p = data.bytes;
    size_t left = data.length;
    while (left > 0) {
        ssize_t n = write(gOut, p, left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) exit(0); // SpringBoard is gone
        p += n;
        left -= (size_t)n;
    }
}

#pragma mark - Views

@interface WGHostedView : NSObject
@property (nonatomic) NSNumber *viewID;
@property (nonatomic, copy) NSString *kind;
@property (nonatomic, copy) NSString *config; // the widget's own configuration (Edit Widget), or nil
@property (nonatomic) WGFamily family;
@property (nonatomic) CGSize size;
@property (nonatomic) UIUserInterfaceStyle scheme;
@property (nonatomic) WGRenderMode mode;
@property (nonatomic, copy) NSArray<NSNumber *> *matrix;
@property (nonatomic) BOOL visible;
@property (nonatomic, strong) id context;      // CAContext (remote)
@property (nonatomic, strong) CALayer *root;   // the context's layer; holds the container's layer
@property (nonatomic, strong) UIWindow *window;
@property (nonatomic, strong) UIViewController *container; // the window's root: holds the widget
@property (nonatomic, strong) UIViewController *shown;
@property (nonatomic) BOOL drawnOnce, rendering, renderAgain, refreshWhenVisible;
@property (nonatomic) BOOL modeChanged; // drawn again even off screen: what shows must match the style
@property (nonatomic, strong) NSTimer *refreshTimer;
@end

@implementation WGHostedView
@end

static NSMutableDictionary<NSNumber *, WGHostedView *> *gViews;
static void WGRender(WGHostedView *v, BOOL placeholder);
static void WGUpdateFlushTimer(void);

// The window's root view (the container) has its layer moved into the remote context. Only
// that layer moves: the widget's views stay ordinary subviews of the container, so putting a new
// drawing in and taking the old one out is plain UIKit. SwiftUI draws nothing in a view laid out
// while its layers are not under the window's, so the container's layer goes back under the
// window while a drawing is put in, and out again in the same transaction (SpringBoard never
// sees it gone).
static void WGShowController(WGHostedView *v, UIViewController *vc) {
    if (!v.window) {
        v.window = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, v.size.width, v.size.height)];
        v.window.backgroundColor = UIColor.clearColor;
        v.container = [UIViewController new];
        v.container.view.backgroundColor = UIColor.clearColor;
        v.window.rootViewController = v.container;
        v.window.hidden = NO;
    }
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    [v.window.layer addSublayer:v.container.view.layer];
    v.window.frame = CGRectMake(0, 0, v.size.width, v.size.height);
    v.window.overrideUserInterfaceStyle = v.scheme;
    v.container.view.frame = v.window.bounds;
    UIViewController *old = v.shown;
    vc.view.backgroundColor = UIColor.clearColor;
    [v.container addChildViewController:vc];
    vc.view.frame = v.container.view.bounds;
    [v.container.view addSubview:vc.view];
    [vc didMoveToParentViewController:v.container];
    [vc.view layoutIfNeeded];
    if (old) {
        [old willMoveToParentViewController:nil];
        [old.view removeFromSuperview];
        [old removeFromParentViewController];
    }
    [v.root addSublayer:v.container.view.layer];
    v.shown = vc;
    [CATransaction commit];
    [CATransaction flush];
}

// A 4×5 color matrix on the context's root layer: clear and tinted icons draw the widget in
// their colors (SpringBoard computes the matrix). A new matrix needs no new drawing.
// The same layout (and type encoding) as Core Animation's CAColorMatrix.
typedef struct { float m11, m12, m13, m14, m15, m21, m22, m23, m24, m25, m31, m32, m33, m34, m35, m41, m42, m43, m44, m45; } CAColorMatrix;

static void WGApplyMatrix(WGHostedView *v) {
    NSArray *filters = nil;
    if (v.matrix.count == 20) {
        id filter = ((id (*)(id, SEL, id))objc_msgSend)(NSClassFromString(@"CAFilter"), NSSelectorFromString(@"filterWithType:"), @"colorMatrix");
        if (filter) {
            CAColorMatrix cm;
            float *values = (float *)&cm;
            for (int i = 0; i < 20; i++) values[i] = v.matrix[i].floatValue;
            [filter setValue:[NSValue value:&cm withObjCType:@encode(CAColorMatrix)] forKey:@"inputColorMatrix"];
            filters = @[ filter ];
        }
    }
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    v.root.filters = filters;
    [CATransaction commit];
}

static void WGScheduleRefresh(WGHostedView *v, NSDate *next) {
    [v.refreshTimer invalidate];
    NSTimeInterval delay = next ? MAX(60, next.timeIntervalSinceNow) : 30 * 60;
    __weak WGHostedView *weak = v;
    v.refreshTimer = [NSTimer scheduledTimerWithTimeInterval:delay repeats:NO block:^(NSTimer *t) {
        WGHostedView *view = weak;
        if (view) WGRender(view, NO);
    }];
    v.refreshTimer.tolerance = MIN(30, delay * 0.1);
}

static void WGRenderFinished(WGHostedView *v) {
    v.rendering = NO;
    if (!v.renderAgain) return;
    v.renderAgain = NO;
    dispatch_async(dispatch_get_main_queue(), ^{ WGRender(v, NO); });
}

// Draws again. A widget off screen waits until it is shown; a refresh asked for while the
// timeline is still being fetched becomes one more drawing after it.
static void WGRender(WGHostedView *v, BOOL placeholder) {
    if (gViews[v.viewID] != v) return;
    if (!v.visible && v.drawnOnce && !placeholder && !v.modeChanged) {
        v.refreshWhenVisible = YES;
        return;
    }
    if (v.rendering) {
        v.renderAgain = YES;
        return;
    }
    v.rendering = YES;
    v.refreshWhenVisible = NO;
    __weak WGHostedView *weak = v;
    WGRenderMode mode = v.mode;
    @try {
        [WGRuntime renderKind:v.kind config:v.config family:v.family size:v.size placeholder:(placeholder || !v.drawnOnce) mode:mode
                       update:^(UIViewController *vc, NSDate *next, BOOL final) {
            WGHostedView *view = weak;
            if (!view || gViews[view.viewID] != view) return;
            // A drawing made for the other rendering mode is not shown (one in the current mode
            // follows: the mode change asked for it).
            BOOL stale = view.mode != mode;
            if (vc && !stale) {
                if (final) view.modeChanged = NO;
                WGShowController(view, vc);
                view.drawnOnce = YES;
                WGSend(@{ WGOp : @"drawn", WGView : view.viewID, @"final" : @(final) });
            } else if (final && !stale && !view.drawnOnce) {
                WGSend(@{ WGOp : @"failed", WGView : view.viewID, @"reason" : @"nothing to draw" });
            }
            if (final) {
                WGScheduleRefresh(view, next);
                WGRenderFinished(view);
            }
        }];
    } @catch (NSException *e) {
        WGLogImportant(@"exception while drawing %@: %@", v.kind, e.reason);
        WGSend(@{ WGOp : @"failed", WGView : v.viewID, @"reason" : e.reason ?: @"exception" });
        WGRenderFinished(v);
    }
}

#pragma mark - Requests

static NSTimer *gIdleTimer;

// No widget to show for a minute: this process is not needed (SpringBoard starts it again).
static void WGCheckIdle(void) {
    [gIdleTimer invalidate];
    gIdleTimer = nil;
    if (gViews.count) return;
    gIdleTimer = [NSTimer scheduledTimerWithTimeInterval:60 repeats:NO block:^(NSTimer *t) {
        if (gViews.count == 0) exit(0);
    }];
}

// The extension is loaded once, on the first request that needs it.
static void WGWhenLoaded(void (^block)(NSString *problem)) {
    static NSMutableArray *waiting;
    static BOOL loaded;
    static NSString *problem;
    if (loaded) {
        block(problem);
        return;
    }
    BOOL first = !waiting;
    if (first) waiting = [NSMutableArray array];
    [waiting addObject:[block copy]];
    if (!first) return;
    if (gBlocked) {
        loaded = YES;
        problem = @"filesystem-sandbox";
        for (void (^b)(NSString *) in waiting) b(problem);
        waiting = [NSMutableArray array];
        return;
    }
    [WGRuntime loadExtension:gExt completion:^(NSArray *widgets, NSString *loadProblem) {
        loaded = YES;
        problem = loadProblem;
        NSArray *blocks = waiting;
        waiting = [NSMutableArray array];
        for (void (^b)(NSString *) in blocks) b(problem);
    }];
}

static void WGList(void) {
    WGWhenLoaded(^(NSString *problem) {
        NSMutableDictionary *m = [@{ WGOp : @"widgets", @"list" : [WGRuntime widgets] } mutableCopy];
        if (problem) m[@"problem"] = problem;
        WGSend(m);
    });
}

static void WGShow(NSDictionary *m) {
    NSNumber *viewID = [m[WGView] isKindOfClass:[NSNumber class]] ? m[WGView] : nil;
    NSString *kind = [m[@"kind"] isKindOfClass:[NSString class]] ? m[@"kind"] : nil;
    CGSize size = CGSizeMake([m[@"w"] doubleValue], [m[@"h"] doubleValue]);
    if (!viewID || !kind || size.width < 1 || size.height < 1) return;
    WGHostedView *v = gViews[viewID];
    BOOL fresh = !v;
    if (fresh) {
        // Touches over a hosted context would go to the process that owns it: they stay with
        // SpringBoard, which sends taps here.
        NSString *const *ignoresHitTest = (NSString *const *)dlsym(RTLD_DEFAULT, "kCAContextIgnoresHitTest");
        id context = ((id (*)(id, SEL, id))objc_msgSend)(NSClassFromString(@"CAContext"), NSSelectorFromString(@"remoteContextWithOptions:"),
                                                         ignoresHitTest ? @{ *ignoresHitTest : @YES } : @{});
        if (!context) {
            WGSend(@{ WGOp : @"failed", WGView : viewID, @"reason" : @"no remote context" });
            return;
        }
        v = [WGHostedView new];
        v.viewID = viewID;
        v.context = context;
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        v.root = [CALayer layer];
        ((void (*)(id, SEL, id))objc_msgSend)(context, NSSelectorFromString(@"setLayer:"), v.root);
        [CATransaction commit];
        gViews[viewID] = v;
    }
    WGLog(@"show %@ %@ %@ %.0fx%.0f %@ %@%@%@", viewID, kind, WGFamilyName((WGFamily)[m[@"family"] intValue]), size.width, size.height, m[@"scheme"],
          m[@"mode"], m[@"matrix"] ? @" (matrix)" : @"", fresh ? @" (new)" : @"");
    WGFamily family = (WGFamily)[m[@"family"] intValue];
    BOOL resized = fresh || ![v.kind isEqualToString:kind] || v.family != family || !CGSizeEqualToSize(v.size, size);
    WGRenderMode mode = [m[@"mode"] isEqual:@"accented"] ? WGRenderModeAccented : WGRenderModeFullColor;
    BOOL remoded = !fresh && mode != v.mode;
    UIUserInterfaceStyle scheme = [m[@"scheme"] isEqual:@"light"] ? UIUserInterfaceStyleLight : UIUserInterfaceStyleDark;
    NSArray *matrix = [m[@"matrix"] isKindOfClass:[NSArray class]] && [m[@"matrix"] count] == 20 ? m[@"matrix"] : nil;
    BOOL wasVisible = v.visible;
    NSString *config = [m[@"config"] isKindOfClass:[NSString class]] ? m[@"config"] : nil;
    BOOL reconfigured = !fresh && !(config == v.config || [config isEqualToString:v.config]);
    v.config = config;
    v.kind = kind;
    v.family = family;
    v.size = size;
    v.mode = mode;
    v.visible = m[@"visible"] ? [m[@"visible"] boolValue] : YES;
    if (fresh || v.scheme != scheme) {
        v.scheme = scheme;
        v.window.overrideUserInterfaceStyle = scheme; // SwiftUI follows without a new timeline
    }
    if (fresh || !(matrix == v.matrix || [matrix isEqualToArray:v.matrix])) {
        v.matrix = matrix;
        WGApplyMatrix(v);
    }
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    v.root.frame = CGRectMake(0, 0, size.width, size.height);
    [CATransaction commit];
    [CATransaction flush];
    uint32_t contextID = ((uint32_t (*)(id, SEL))objc_msgSend)(v.context, NSSelectorFromString(@"contextId"));
    WGSend(@{ WGOp : @"context", WGView : viewID, @"id" : @(contextID) });
    WGCheckIdle();
    WGUpdateFlushTimer();
    if (gBlocked) {
        WGSend(@{ WGOp : @"failed", WGView : viewID, @"reason" : @"filesystem-sandbox" });
        return;
    }
    if (resized) {
        if (!fresh) v.drawnOnce = NO; // a new size starts from its placeholder
        WGWhenLoaded(^(NSString *problem) {
            if (problem) WGSend(@{ WGOp : @"failed", WGView : viewID, @"reason" : problem });
            else WGRender(v, YES);
        });
    } else if (remoded || reconfigured) {
        v.modeChanged = YES;
        WGRender(v, NO); // drawn again in the other mode; the current drawing stays until then
    } else if (v.visible && !wasVisible && v.refreshWhenVisible) {
        WGRender(v, NO);
    } else if (v.drawnOnce) {
        WGSend(@{ WGOp : @"drawn", WGView : viewID, @"final" : @YES });
    }
}

#pragma mark Edit Widget

static void WGReply(NSDictionary *m, NSDictionary *answer) {
    NSMutableDictionary *r = [answer mutableCopy] ?: [NSMutableDictionary dictionary];
    r[WGOp] = @"reply";
    if (m[@"req"]) r[@"req"] = m[@"req"];
    WGSend(r);
}

static void WGConfigure(NSDictionary *m) {
    NSString *op = m[WGOp];
    NSString *kind = [m[@"kind"] isKindOfClass:[NSString class]] ? m[@"kind"] : nil;
    NSString *config = [m[@"config"] isKindOfClass:[NSString class]] ? m[@"config"] : nil;
    if (!kind || !config) {
        WGReply(m, @{ @"error" : @"Nothing to edit." });
        return;
    }
    WGWhenLoaded(^(NSString *problem) {
        if (problem) {
            WGReply(m, @{ @"error" : problem });
        } else if ([op isEqual:@"config-params"]) {
            [WGRuntime parametersForKind:kind config:config reply:^(NSDictionary *a) { WGReply(m, a); }];
        } else if ([op isEqual:@"config-options"]) {
            [WGRuntime optionsForKind:kind config:config parameter:m[@"param"] reply:^(NSDictionary *a) { WGReply(m, a); }];
        } else {
            NSString *error = [WGRuntime setParameter:m[@"param"] kind:kind config:config value:[m[@"value"] isKindOfClass:[NSDictionary class]] ? m[@"value"] : @{}];
            WGReply(m, error ? @{ @"error" : error } : @{ @"ok" : @YES });
            if (error) return;
            // Every view of this widget draws its new configuration, even out of sight.
            for (WGHostedView *v in gViews.allValues) {
                if (![v.kind isEqualToString:kind] || ![v.config isEqualToString:config]) continue;
                v.modeChanged = YES;
                WGRender(v, NO);
            }
        }
    });
}

static void WGVisible(NSDictionary *m) {
    WGHostedView *v = gViews[m[WGView]];
    if (!v) return;
    BOOL on = [m[@"on"] boolValue];
    WGLog(@"view %@ %@", v.viewID, on ? @"visible" : @"out of sight");
    if (on == v.visible) return;
    v.visible = on;
    WGUpdateFlushTimer();
    if (on && v.refreshWhenVisible) WGRender(v, NO);
}

static void WGHide(NSDictionary *m) {
    WGHostedView *v = gViews[m[WGView]];
    if (!v) return;
    [v.refreshTimer invalidate];
    // The container's layer goes back under the window before UIKit takes the window apart.
    if (v.window) {
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        [v.window.layer addSublayer:v.container.view.layer];
        [CATransaction commit];
    }
    v.window.hidden = YES;
    v.window.rootViewController = nil;
    [gViews removeObjectForKey:v.viewID];
    WGCheckIdle();
    WGUpdateFlushTimer();
}

static void WGRefreshAll(void) {
    for (WGHostedView *v in gViews.allValues) WGRender(v, NO);
}

#pragma mark - Committing what SwiftUI changes

// Without UIApplication nothing commits the implicit transactions SwiftUI opens when it updates
// by itself (Text timers, animations): a run loop observer does, after each pass that did work,
// as UIKit's would. A slow timer keeps a visible widget moving if nothing else wakes the run loop.
static void WGInstallCommitObserver(void) {
    CFRunLoopObserverRef observer = CFRunLoopObserverCreateWithHandler(kCFAllocatorDefault, kCFRunLoopBeforeWaiting, true, 2000000,
                                                                       ^(CFRunLoopObserverRef o, CFRunLoopActivity a) { [CATransaction flush]; });
    CFRunLoopAddObserver(CFRunLoopGetMain(), observer, kCFRunLoopCommonModes);
}

static void WGUpdateFlushTimer(void) {
    static NSTimer *timer;
    BOOL anyVisible = NO;
    for (WGHostedView *v in gViews.allValues) anyVisible = anyVisible || v.visible;
    if (anyVisible && !timer) {
        timer = [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *t) { [CATransaction flush]; }];
        timer.tolerance = 0.2;
    } else if (!anyVisible && timer) {
        [timer invalidate];
        timer = nil;
    }
}

#pragma mark - Taps

static void WGCollectAXElements(id node, NSMutableArray *out, int depth) {
    if (!node || depth > 12 || out.count > 400) return;
    if ([node isAccessibilityElement]) [out addObject:node];
    NSArray *children = nil;
    @try { children = [node accessibilityElements]; } @catch (NSException *e) {}
    if (children.count) {
        for (id c in children) WGCollectAXElements(c, out, depth + 1);
    } else if ([node respondsToSelector:@selector(accessibilityElementCount)]) {
        NSInteger n = [node accessibilityElementCount];
        for (NSInteger i = 0; n != NSNotFound && i < n && i < 100; i++) WGCollectAXElements([node accessibilityElementAtIndex:i], out, depth + 1);
    }
    if ([node isKindOfClass:[UIView class]] && !children.count) {
        for (UIView *sub in ((UIView *)node).subviews) WGCollectAXElements(sub, out, depth + 1);
    }
}

// The smallest button or link under the point; else, as iOS does, the nearest one whose 44 pt
// target holds it.
static id WGControlAtPointIn(NSArray *elements, CGPoint sp) {
    id best = nil;
    CGFloat bestArea = CGFLOAT_MAX, bestDistance = CGFLOAT_MAX;
    for (id e in elements) {
        if (!([e accessibilityTraits] & (UIAccessibilityTraitButton | UIAccessibilityTraitLink))) continue;
        CGRect f = [e accessibilityFrame];
        if (CGRectContainsPoint(f, sp) && f.size.width * f.size.height < bestArea) {
            best = e;
            bestArea = f.size.width * f.size.height;
        }
    }
    if (best) return best;
    for (id e in elements) {
        if (!([e accessibilityTraits] & (UIAccessibilityTraitButton | UIAccessibilityTraitLink))) continue;
        CGRect f = [e accessibilityFrame];
        CGRect target = CGRectInset(f, MIN(0, (f.size.width - 44) / 2), MIN(0, (f.size.height - 44) / 2));
        CGFloat d = hypot(sp.x - CGRectGetMidX(f), sp.y - CGRectGetMidY(f));
        if (CGRectContainsPoint(target, sp) && d < bestDistance) {
            best = e;
            bestDistance = d;
        }
    }
    return best;
}

// The window is at the screen's origin, so the point in the view is tried as a screen point too:
// the conversion gave other numbers while the view's layer was in the remote context, and
// Spotify's 再生 and Widget Timer's Play were missed (build 7a2ff058b10f).
static id WGControlAtPoint(UIView *view, CGPoint p) {
    NSMutableArray *elements = [NSMutableArray array];
    WGCollectAXElements(view, elements, 0);
    CGPoint sp = [view convertPoint:p toCoordinateSpace:UIScreen.mainScreen.coordinateSpace];
    return WGControlAtPointIn(elements, sp) ?: WGControlAtPointIn(elements, p);
}

// Links: SwiftUI opens a Link's URL through the application (or the window's scene). This
// process is not the app, so every URL it would open goes to SpringBoard, which opens the app
// with it, as iOS does with a widget's links.
static BOOL gOpenedURL; // a URL went to SpringBoard since the last tap began

static void WGSendOpen(NSURL *url) {
    if (!url.absoluteString) return;
    gOpenedURL = YES;
    WGLog(@"opens %@", url.absoluteString);
    WGSend(@{ WGOp : @"open", @"url" : url.absoluteString });
}

static void WGOpenURLOptions(id self, SEL _cmd, NSURL *url, id options, void (^completion)(BOOL)) {
    WGSendOpen(url);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(url != nil); });
}
static BOOL WGOpenURL(id self, SEL _cmd, NSURL *url) {
    WGSendOpen(url);
    return url != nil;
}
static void WGExtensionOpenURL(id self, SEL _cmd, NSURL *url, void (^completion)(BOOL)) {
    WGSendOpen(url);
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(url != nil); });
}

static void WGInstallOpenURLHooks(void) {
    struct { Class cls; SEL sel; IMP imp; } hooks[] = {
        { [UIApplication class], @selector(openURL:options:completionHandler:), (IMP)WGOpenURLOptions },
        { [UIApplication class], NSSelectorFromString(@"openURL:"), (IMP)WGOpenURL },
        { [UIScene class], @selector(openURL:options:completionHandler:), (IMP)WGOpenURLOptions },
        { [NSExtensionContext class], @selector(openURL:completionHandler:), (IMP)WGExtensionOpenURL },
    };
    for (size_t i = 0; i < sizeof hooks / sizeof hooks[0]; i++) {
        Method m = class_getInstanceMethod(hooks[i].cls, hooks[i].sel);
        if (m) method_setImplementation(m, hooks[i].imp);
    }
}

// A tap SwiftUI's own gestures see: a touch down and up at the point, sent through UIKit as
// in-process UI tests do (a UITouch with an IOHIDEvent like the digitizer's). Buttons, links
// and toggles then act as they do in the app, wherever SwiftUI put them.
typedef struct __IOHIDEvent *IOHIDEventRef;
static IOHIDEventRef (*pCreateDigitizer)(CFAllocatorRef, uint64_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, double, double, double, double, double, Boolean, Boolean, uint32_t);
static IOHIDEventRef (*pCreateFinger)(CFAllocatorRef, uint64_t, uint32_t, uint32_t, uint32_t, double, double, double, double, double, double, double, double, double, double, Boolean, Boolean, uint32_t);
static void (*pSetInteger)(IOHIDEventRef, uint32_t, long);
static void (*pAppend)(IOHIDEventRef, IOHIDEventRef, uint32_t);

static BOOL WGTouchesAvailable(void) {
    static BOOL ok;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *io = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
        if (!io) return;
        pCreateDigitizer = dlsym(io, "IOHIDEventCreateDigitizerEvent");
        pCreateFinger = dlsym(io, "IOHIDEventCreateDigitizerFingerEventWithQuality");
        pSetInteger = dlsym(io, "IOHIDEventSetIntegerValue");
        pAppend = dlsym(io, "IOHIDEventAppendEvent");
        ok = pCreateDigitizer && pCreateFinger && pSetInteger && pAppend &&
             [UITouch instancesRespondToSelector:NSSelectorFromString(@"_setHidEvent:")] &&
             [UIApplication instancesRespondToSelector:NSSelectorFromString(@"_touchesEvent")];
    });
    return ok;
}

static IOHIDEventRef WGHIDEvent(CGPoint p, BOOL down) {
    enum { HandTransducer = 3, RangeMask = 1 << 0, TouchMask = 1 << 1 };
    const uint32_t displayIntegrated = (11 << 16) | 25; // kIOHIDEventFieldDigitizerIsDisplayIntegrated
    uint64_t t = mach_absolute_time();
    IOHIDEventRef hand = pCreateDigitizer(kCFAllocatorDefault, t, HandTransducer, 0, 0, TouchMask, 0, 0, 0, 0, 0, 0, false, down, 0);
    pSetInteger(hand, displayIntegrated, 1);
    IOHIDEventRef finger = pCreateFinger(kCFAllocatorDefault, t, 1, 2, RangeMask | TouchMask, p.x, p.y, 0, 0, 0, 5, 5, 1, 1, 1, down, down, 0);
    pSetInteger(finger, displayIntegrated, 1);
    pAppend(hand, finger, 0);
    CFRelease(finger);
    return hand;
}

static void WGSet(id target, NSString *selector, void *value, size_t size) {
    SEL sel = NSSelectorFromString(selector);
    if (![target respondsToSelector:sel]) return;
    NSMethodSignature *sig = [target methodSignatureForSelector:sel];
    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    inv.selector = sel;
    inv.target = target;
    if (sig.numberOfArguments > 2) [inv setArgument:value atIndex:2];
    if (sig.numberOfArguments > 3) {
        BOOL yes = YES;
        [inv setArgument:&yes atIndex:3];
    }
    [inv invoke];
}

static void WGSendTouch(UITouch *touch, UIWindow *window, CGPoint p, UITouchPhase phase) {
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    WGSet(touch, @"setPhase:", &phase, sizeof phase);
    WGSet(touch, @"setTimestamp:", &now, sizeof now);
    IOHIDEventRef hid = WGHIDEvent(p, phase != UITouchPhaseEnded);
    ((void (*)(id, SEL, void *))objc_msgSend)(touch, NSSelectorFromString(@"_setHidEvent:"), hid);
    UIEvent *event = ((id (*)(id, SEL))objc_msgSend)(UIApplication.sharedApplication, NSSelectorFromString(@"_touchesEvent"));
    ((void (*)(id, SEL))objc_msgSend)(event, NSSelectorFromString(@"_clearTouches"));
    if ([event respondsToSelector:NSSelectorFromString(@"_setHIDEvent:")])
        ((void (*)(id, SEL, void *))objc_msgSend)(event, NSSelectorFromString(@"_setHIDEvent:"), hid);
    ((void (*)(id, SEL, id, BOOL))objc_msgSend)(event, NSSelectorFromString(@"_addTouch:forDelayedDelivery:"), touch, NO);
    [UIApplication.sharedApplication sendEvent:event];
    CFRelease(hid);
}

// Returns what was under the point (for the log), or nil when no touch could be made.
static NSString *WGSynthesizeTap(WGHostedView *v, CGPoint p) {
    if (!WGTouchesAvailable() || !v.window || !v.shown) return nil;
    UIWindow *window = v.window;
    // The container's layer lives in the remote context; UIKit's geometry needs it under the
    // window while the touch is delivered (as when a drawing is put in).
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    [window.layer addSublayer:v.container.view.layer];
    UIView *hit = [window hitTest:p withEvent:nil];
    NSString *what = hit ? NSStringFromClass([hit class]) : @"nothing";
    if (hit) {
        UITouch *touch = [UITouch new];
        WGSet(touch, @"setWindow:", &window, sizeof window);
        WGSet(touch, @"setView:", &hit, sizeof hit);
        if ([touch respondsToSelector:NSSelectorFromString(@"setGestureView:")]) WGSet(touch, @"setGestureView:", &hit, sizeof hit);
        NSUInteger taps = 1;
        WGSet(touch, @"setTapCount:", &taps, sizeof taps);
        WGSet(touch, @"_setLocationInWindow:resetPrevious:", &p, sizeof p);
        BOOL yes = YES;
        WGSet(touch, @"_setIsFirstTouchForView:", &yes, sizeof yes);
        WGSet(touch, @"setIsTap:", &yes, sizeof yes);
        @try {
            WGSendTouch(touch, window, p, UITouchPhaseBegan);
            WGSendTouch(touch, window, p, UITouchPhaseEnded);
        } @catch (NSException *e) {
            WGLogImportant(@"tap at %.0f,%.0f: %@", p.x, p.y, e.reason);
            what = nil;
        }
    }
    [v.root addSublayer:v.container.view.layer];
    [CATransaction commit];
    return what;
}

static NSString *WGDescribeControls(UIView *view) {
    NSMutableArray *elements = [NSMutableArray array];
    WGCollectAXElements(view, elements, 0);
    NSMutableArray *parts = [NSMutableArray array];
    for (id e in elements) {
        if (parts.count >= 8) break;
        UIAccessibilityTraits t = [e accessibilityTraits];
        CGRect f = [e accessibilityFrame];
        [parts addObject:[NSString stringWithFormat:@"\"%@\"%@%@ %.0f,%.0f %.0fx%.0f", [e accessibilityLabel] ?: @"", (t & UIAccessibilityTraitButton) ? @" button" : @"",
                                                    (t & UIAccessibilityTraitLink) ? @" link" : @"", f.origin.x, f.origin.y, f.size.width, f.size.height]];
    }
    return [NSString stringWithFormat:@"%lu element(s)%@%@", (unsigned long)elements.count, parts.count ? @": " : @"", [parts componentsJoinedByString:@"; "]];
}

static void WGTap(NSDictionary *m) {
    NSNumber *viewID = [m[WGView] isKindOfClass:[NSNumber class]] ? m[WGView] : @0;
    WGHostedView *v = gViews[viewID];
    CGPoint p = CGPointMake([m[@"x"] doubleValue], [m[@"y"] doubleValue]);
    id control = v.shown ? WGControlAtPoint(v.shown.view, p) : nil;
    if (!control) {
        // No button or link in the accessibility tree there: the tap goes to SwiftUI's own
        // gestures. If it opens a URL (a Link), SpringBoard opens the app with it; if nothing
        // happens, SpringBoard opens the app, as iOS does for a tap outside a control.
        gOpenedURL = NO;
        NSString *hit = WGSynthesizeTap(v, p);
        WGLog(@"tap %@ at %.0f,%.0f: touched %@; %@", v.kind, p.x, p.y, hit ?: @"(no touch)", v.shown ? WGDescribeControls(v.shown.view) : @"no view");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            WGSend(@{ WGOp : @"tapped", WGView : viewID, @"result" : gOpenedURL ? @"link" : @"none" });
        });
        return;
    }
    UIAccessibilityTraits traits = [control accessibilityTraits];
    BOOL link = (traits & UIAccessibilityTraitLink) && !(traits & UIAccessibilityTraitButton);
    NSString *label = [control accessibilityLabel] ?: @"";
    WGLog(@"tap %@ at %.0f,%.0f: %@ \"%@\"", v.kind, p.x, p.y, link ? @"link" : @"button", label);
    if (!link) {
        // Intents iOS runs in the app's process (it opens, or runs them in the background, or
        // may continue them there) need the app: its code expects the app's own setup and
        // could not run here (ToDo's "complete" took this process down). When the extension's
        // button intents are all of that kind, the app opens.
        NSDictionary *placement = [WGRuntime intentPlacement];
        NSMutableOrderedSet *inApp = [NSMutableOrderedSet orderedSetWithArray:placement[@"opensApp"]];
        [inApp addObjectsFromArray:placement[@"inAppBackground"]];
        [inApp addObjectsFromArray:placement[@"foregroundContinuable"]];
        NSMutableArray *here = [placement[@"here"] mutableCopy];
        [here removeObjectsInArray:placement[@"foregroundContinuable"]];
        if (inApp.count && !here.count) {
            WGSend(@{ WGOp : @"tapped", WGView : viewID, @"result" : @"app", @"label" : label, @"intents" : [inApp.array componentsJoinedByString:@", "] });
            return;
        }
    }
    gOpenedURL = NO;
    BOOL ok = NO;
    @try {
        ok = [control accessibilityActivate];
    } @catch (NSException *e) {
        WGLogImportant(@"exception while running \"%@\": %@", label, e.reason);
    }
    if (!ok) {
        // The element would not act by itself: a touch on it does what a finger would.
        CGRect f = [control accessibilityFrame];
        CGPoint c = [v.shown.view convertPoint:CGPointMake(CGRectGetMidX(f), CGRectGetMidY(f)) fromCoordinateSpace:UIScreen.mainScreen.coordinateSpace];
        ok = WGSynthesizeTap(v, CGRectContainsPoint(v.shown.view.bounds, c) ? c : p) != nil;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(((link || !ok) ? 0.6 : 0) * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSString *result = gOpenedURL ? @"link" : ok ? (link ? @"none" : @"button") : @"none";
        WGSend(@{ WGOp : @"tapped", WGView : viewID, @"result" : result, @"label" : label });
        if (![result isEqual:@"button"]) return;
        // The button's intent ran: the widgets reload their timelines, as on iOS.
        for (NSNumber *d in @[ @0.7, @2.5 ]) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(d.doubleValue * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ WGRefreshAll(); });
        }
    });
}

#pragma mark - The pipe

static void WGHandle(NSDictionary *m) {
    NSString *op = m[WGOp];
    if ([op isEqual:@"show"]) WGShow(m);
    else if ([op isEqual:@"visible"]) WGVisible(m);
    else if ([op isEqual:@"tap"]) WGTap(m);
    else if ([op isEqual:@"hide"]) WGHide(m);
    else if ([op isEqual:@"list"]) WGList();
    else if ([op hasPrefix:@"config-"]) WGConfigure(m);
    else if ([op isEqual:@"quit"]) exit(0);
    else if ([op isEqual:@"log"]) WGLogSetEnabled([m[@"on"] boolValue]);
}

static void WGReadRequests(void) {
    static dispatch_source_t source;
    static WGLineReader *reader;
    reader = [WGLineReader new];
    fcntl(STDIN_FILENO, F_SETFL, fcntl(STDIN_FILENO, F_GETFL) | O_NONBLOCK);
    source = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, STDIN_FILENO, 0, dispatch_get_main_queue());
    dispatch_source_set_event_handler(source, ^{
        uint8_t buf[8192];
        for (;;) {
            ssize_t n = read(STDIN_FILENO, buf, sizeof buf);
            if (n == 0) exit(0); // SpringBoard closed the pipe
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno != EAGAIN) exit(0);
                return;
            }
            [reader appendBytes:buf length:(size_t)n handler:^(NSDictionary *message) { WGHandle(message); }];
        }
    });
    dispatch_resume(source);
}

// What runs once UIKit is up: SwiftUI draws in windows, which need the UIApplication. (Escapist
// starts a program like this one in place of its extension's UIApplicationMain, so the host
// calls UIApplicationMain itself, as an app does.)
static void WGHostStart(void) {
    gViews = [NSMutableDictionary dictionary];
    [WGRuntime installCrashLog];

    // SwiftUI builds the accessibility tree (where buttons and links are found) only when
    // accessibility is in use.
    void *ax = dlopen("/usr/lib/libAccessibility.dylib", RTLD_NOW);
    void (*setEnabled)(BOOL) = ax ? (void (*)(BOOL))dlsym(ax, "_AXSApplicationAccessibilitySetEnabled") : NULL;
    if (setEnabled) setEnabled(YES);
    WGInstallOpenURLHooks();

    [[NSNotificationCenter defaultCenter] addObserverForName:WGRuntimeDataChangedNotification object:nil queue:NSOperationQueue.mainQueue
                                                  usingBlock:^(NSNotification *note) { WGRefreshAll(); }];
    WGInstallCommitObserver();

    // A process that cannot read the app's extension or its work folder can draw nothing.
    gBlocked = access(WGWorkDirectory().fileSystemRepresentation, W_OK) != 0 || access(gExt.extensionPath.fileSystemRepresentation, R_OK) != 0;
    if (gBlocked) WGLogImportant(@"cannot reach its files (%@, %@)", WGWorkDirectory(), gExt.extensionPath);

    WGReadRequests();
    WGCheckIdle();
    WGSend(@{ WGOp : @"ready", @"pid" : @(getpid()), @"blocked" : @(gBlocked), @"version" : @WG_VERSION });
    WGLog(@"host %s started (UIApplication %@)", WG_VERSION, UIApplication.sharedApplication ? @"up" : @"missing");
}

@interface WGHostAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation WGHostAppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    static dispatch_once_t once;
    dispatch_once(&once, ^{ WGHostStart(); });
    return YES;
}
@end

// ---- --probe-framework: what of iOS's own SpringBoard code runs in Escapist ----
//
// The plan (CLAUDE.md §4.9) is to run more of iOS's own SpringBoard code (SpringBoard.framework,
// SpringBoardFoundation, FrontBoard, all in the device's shared cache) in place of Escapist's own.
// Loading one in Escapist's SpringBoard could take the home screen down, so the Logs run this in a
// process of its own, one framework per process: "EscapistWidgetHost --probe-framework <path>
// [class …]". It loads the framework (as Escapist's SpringBoard loads SpringBoardHome: as an
// internal build would), counts its classes and says which of the named classes are there. A crash
// shows in the Logs as the signal of this process.
static int WGProbeFramework(int argc, char *argv[]) {
    if (argc < 3) { printf("usage: --probe-framework <path> [class …]\n"); return 2; }
    const char *path = argv[2];
    void (*bypass)(void (^)(void)) = (void (*)(void (^)(void)))dlsym(RTLD_DEFAULT, "bypass_os_variant_has_internal_content");
    __block void *handle = NULL;
    uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    void (^load)(void) = ^{ handle = dlopen(path, RTLD_NOW | RTLD_GLOBAL); };
    if (bypass) bypass(load); else load();
    double ms = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0) / 1e6;
    if (handle == NULL) {
        const char *e = dlerror();
        printf("%s: NOT loaded (%.0f ms): %s\n", path, ms, e ? e : "?");
        return 1;
    }
    unsigned int n = 0;
    const char **names = objc_copyClassNamesForImage(path, &n);
    free(names);
    printf("%s: loaded in %.0f ms, %u classes, os_variant bypass %s\n", path, ms, n, bypass ? "used" : "not found");
    NSMutableArray *present = [NSMutableArray array], *missing = [NSMutableArray array];
    for (int i = 3; i < argc; i++) {
        Class c = objc_getClass(argv[i]);
        if (c == Nil) { [missing addObject:@(argv[i])]; continue; }
        Dl_info info = {0};
        dladdr((__bridge const void *)c, &info);
        NSString *where = info.dli_fname ? @(info.dli_fname).lastPathComponent : @"?";
        [present addObject:[NSString stringWithFormat:@"%s (%@)", argv[i], where]];
    }
    if (present.count) printf("  present: %s\n", [present componentsJoinedByString:@", "].UTF8String);
    if (missing.count) printf("  missing: %s\n", [missing componentsJoinedByString:@", "].UTF8String);
    fflush(stdout);
    return 0;
}

extern int WGDeckSamples(int argc, char **argv);

int main(int argc, char *argv[]) {
    if (argc >= 2 && !strcmp(argv[1], "--deck-samples")) {
        @autoreleasepool {
            setvbuf(stdout, NULL, _IONBF, 0);
            void (*wrap)(void (^)(void)) = (void (*)(void (^)(void)))dlsym(RTLD_DEFAULT, "bypass_os_variant_has_internal_content");
            if (!wrap) { puts("deck-error: loader unavailable"); return 7; }
            __block void *handle = NULL;
            wrap(^{ handle = dlopen("/System/Library/PrivateFrameworks/SpringBoard.framework/SpringBoard", RTLD_NOW | RTLD_GLOBAL); });
            if (!handle) { printf("deck-error: %s\n", dlerror() ?: "framework unavailable"); return 8; }
            int result = WGDeckSamples(argc, argv);
            fflush(stdout);
            return result;
        }
    }
    if (argc >= 2 && strcmp(argv[1], "--probe-framework") == 0) {
        @autoreleasepool { return WGProbeFramework(argc, argv); }
    }
    @autoreleasepool {
        NSMutableArray *args = [NSMutableArray array];
        for (int i = 1; i < argc; i++) [args addObject:@(argv[i])];
        gExt = [WGExtension extensionWithArguments:args];
        if (!gExt) {
            fprintf(stderr, "usage: EscapistWidgetHost <extension id> <app id> <app name> <app path> <extension path> <executable> <data container>\n");
            return 1;
        }
        signal(SIGPIPE, SIG_IGN);
        // The app's code may print (Swift's print() writes to stdout): the messages get a
        // descriptor of their own, and stdout goes where stderr goes.
        int out = dup(STDOUT_FILENO);
        if (out >= 0) {
            fcntl(out, F_SETFD, FD_CLOEXEC);
            gOut = out;
            dup2(STDERR_FILENO, STDOUT_FILENO);
        }
        const char *log = getenv("WG_DIAGNOSTIC_LOG");
        WGLogSetEnabled(log && atoi(log));
        WGLogSetTag([NSString stringWithFormat:@"[%@ %d] ", gExt.appName, getpid()]);
        if (UIApplication.sharedApplication) {
            WGHostStart();
            CFRunLoopRun();
            return 0;
        }
    }
    return UIApplicationMain(argc, argv, nil, NSStringFromClass([WGHostAppDelegate class]));
}
