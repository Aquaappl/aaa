//
//  KGCoverSheetHost.m
//  KAGURA
//

#import "KGCoverSheetHost.h"
#import <objc/message.h>
#import <objc/runtime.h>
#import <notify.h>

#define KGCS_LOG(...) do { NSLog(@"[coversheet] " __VA_ARGS__); } while (0)

#pragma mark - Layout diagnostics

// The sheet pins its content wrapper to a half-height canvas when hosted outside
// SpringBoard. Trace who calls -setFrame: on that wrapper so the sizing source
// can be identified from the device.
static IMP o_wrapperSetFrame = NULL;

static void kgcs_wrapperSetFrame(id self, SEL _cmd, CGRect frame) {
    static int logged = 0;
    if (logged < 2 && (int)frame.size.height == 422) {
        logged++;
        NSString *stack = [NSThread.callStackSymbols componentsJoinedByString:@"\n"];
        NSString *report = [NSString stringWithFormat:
            @"wrapper %@ setFrame %@\nview=%@\n%@\n\n",
            NSStringFromCGRect(frame), NSStringFromClass([self class]),
            self, stack];
        NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:
            @"kagura-coversheet-frame.txt"];
        NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
        if (handle) {
            [handle seekToEndOfFile];
            [handle writeData:[report dataUsingEncoding:NSUTF8StringEncoding]];
            [handle closeFile];
        } else {
            [report writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
    }
    if (o_wrapperSetFrame) {
        ((void (*)(id, SEL, CGRect))o_wrapperSetFrame)(self, _cmd, frame);
    } else {
        struct objc_super super = { self, [UIView class] };
        ((void (*)(struct objc_super *, SEL, CGRect))objc_msgSendSuper)(&super, _cmd, frame);
    }
}

static void KGCoverSheetInstallFrameTrace(void) {
    static BOOL installed = NO;
    if (installed) return;
    installed = YES;
    Class cls = NSClassFromString(@"BSUIOrientationTransformWrapperView");
    if (!cls) return;
    SEL selector = NSSelectorFromString(@"setFrame:");
    Method inherited = class_getInstanceMethod(cls, selector);
    if (!inherited) return;
    const char *types = method_getTypeEncoding(inherited);
    o_wrapperSetFrame = method_getImplementation(inherited);
    // Only trace when the class declares its own setFrame:; otherwise the method
    // resolves to UIView's and swapping it would touch every view in the process.
    BOOL declaresOwn = NO;
    unsigned int count = 0;
    Method *own = class_copyMethodList(cls, &count);
    for (unsigned int i = 0; i < count; i++) {
        if (method_getName(own[i]) == selector) { declaresOwn = YES; break; }
    }
    free(own);
    if (declaresOwn) {
        method_setImplementation(inherited, (IMP)kgcs_wrapperSetFrame);
    } else {
        o_wrapperSetFrame = NULL;
        class_addMethod(cls, selector, (IMP)kgcs_wrapperSetFrame, types);
    }
}

static NSString *const KGHomeReturnNotificationName = @"jp.amania.kagura.guest.returnHome";
static int gHomeReturnToken = -1;
static BOOL gCoverSheetInstalled = NO;

#pragma mark - Legacy status bar compatibility

// iOS 27 removed -[UIApplication statusBar] / -statusBarWindow outright: calling
// either raises NSInternalInconsistencyException. CoverSheet still asks for them
// while building its view. Hand back detached, hidden stand-ins so the sheet can
// lay itself out. Nothing reads them afterwards, and the real window scene status
// bar is untouched.
static void KGCoverSheetInstallStatusBarStubs(void) {
    static BOOL installed = NO;
    if (installed) return;
    installed = YES;

    Class applicationClass = object_getClass(UIApplication.sharedApplication);
    if (!applicationClass) return;

    static UIView *statusStub = nil;
    static UIWindow *windowStub = nil;
    statusStub = [[UIView alloc] initWithFrame:CGRectZero];
    statusStub.hidden = YES;
    statusStub.userInteractionEnabled = NO;
    windowStub = [[UIWindow alloc] initWithFrame:CGRectZero];
    windowStub.hidden = YES;
    windowStub.userInteractionEnabled = NO;

    struct { const char *name; id value; } stubs[] = {
        { "statusBar", statusStub },
        { "statusBarWindow", windowStub },
    };
    for (size_t i = 0; i < sizeof(stubs) / sizeof(stubs[0]); i++) {
        SEL selector = NSSelectorFromString(@(stubs[i].name));
        Method inherited = class_getInstanceMethod(applicationClass, selector);
        if (!inherited) continue;
        // SpringBoard's UIApplication subclass receives these calls, so the
        // override has to live on that class rather than on UIApplication.
        class_addMethod(applicationClass, selector,
                        method_getImplementation(inherited), method_getTypeEncoding(inherited));
        Method local = class_getInstanceMethod(applicationClass, selector);
        id value = stubs[i].value;
        IMP replacement = imp_implementationWithBlock(^id(id application) { return value; });
        if (local) method_setImplementation(local, replacement);
    }
}

#pragma mark - CoverSheet construction

// SpringBoard constructs its own context and passes it to the CoverSheet
// initializer; without one the sheet keeps its compact overlay geometry. Build
// the same object in-process (KAGURA loads SpringBoard.framework at startup).
static id KGCoverSheetMakeContext(UIWindowScene *scene) {
    for (NSString *name in @[@"SBDefaultCoverSheetContext", @"CSCoverSheetContext",
                             @"SBCoverSheetContext"]) {
        Class cls = NSClassFromString(name);
        SEL init = NSSelectorFromString(@"init");
        if (!cls || ![cls instancesRespondToSelector:init]) continue;
        @try {
            id context = ((id (*)(id, SEL))objc_msgSend)([cls alloc], init);
            if (context) {
                KGCS_LOG("context: created %@", name);
                // SpringBoard hands over its scene; without one the sheet cannot
                // resolve the full-screen canvas and keeps the compact panel.
                SEL setScene = NSSelectorFromString(@"setWindowScene:");
                if (scene && [context respondsToSelector:setScene]) {
                    ((void (*)(id, SEL, id))objc_msgSend)(context, setScene, scene);
                    KGCS_LOG("context: windowScene set (%@)", scene);
                }
                return context;
            }
        } @catch (NSException *exception) {
            KGCS_LOG("context: %@ init threw %s", name, exception.reason.UTF8String ?: "");
        }
    }
    KGCS_LOG("context: none available");
    return nil;
}

static UIViewController *KGCoverSheetCreateController(UIWindowScene *scene) {
    Class pageClass = NSClassFromString(@"CSMainPageContentViewController");
    SEL pageInit = NSSelectorFromString(@"initWithAuthenticationProvider:");
    if (!pageClass || !class_getInstanceMethod(pageClass, pageInit)) {
        KGCS_LOG("create: main page class/method missing (%@)", pageClass);
        return nil;
    }
    id page = ((id (*)(id, SEL, id))objc_msgSend)([pageClass alloc], pageInit, nil);
    if (!page) {
        KGCS_LOG("create: main page init returned nil");
        return nil;
    }

    Class sheetClass = NSClassFromString(@"CSCoverSheetViewController");
    SEL sheetInit = NSSelectorFromString(@"initWithPageViewControllers:mainPageContentViewController:context:");
    if (!sheetClass || !class_getInstanceMethod(sheetClass, sheetInit)) {
        KGCS_LOG("create: sheet class/method missing (%@)", sheetClass);
        return nil;
    }
    // An empty page list trips CoverSheet's own assertion (newPageIndex ==
    // NSNotFound), so the main page doubles as the only page. SpringBoard also
    // hands over a context object; build the same one in-process.
    id context = KGCoverSheetMakeContext(scene);
    id sheet = ((id (*)(id, SEL, id, id, id))objc_msgSend)([sheetClass alloc], sheetInit,
                                                          @[page], page, context);
    KGCS_LOG("create: page=%@ sheet=%@", NSStringFromClass([page class]),
             sheet ? NSStringFromClass([sheet class]) : @"nil");
    return [sheet isKindOfClass:UIViewController.class] ? sheet : nil;
}

// Dump the presentation-related getters of a CoverSheet object. Values written to
// a device file because console capture is unreliable; the goal is to find which
// property carries the half-height (422) canvas.
static void KGCoverSheetProbeProperties(id object, NSString *label) {
    if (!object) return;
    NSMutableString *out = [NSMutableString stringWithFormat:@"probe %@ (%@)\n",
        label, NSStringFromClass([object class])];
    NSArray<NSString *> *getters = @[
        @"coverSheetContext", @"presentationRegions", @"presentationCoordinateSpace",
        @"presentationStyle", @"presentationType", @"presentationAltitude",
        @"activePresentation", @"initialOverlayPresentationProgress",
        @"presentationTransition", @"presentationFrameRateRangeReason",
        @"mainPagePresentationViewController", @"pageViewControllers",
        @"layoutStrategy", @"focusActivityHeight", @"timeTextHeight",
        @"_complicationHeight", @"remoteContentComplicationHeightInset",
    ];
    Class cls = [object class];
    for (NSString *name in getters) {
        SEL getter = NSSelectorFromString(name);
        Method method = class_getInstanceMethod(cls, getter);
        if (!method) { [out appendFormat:@"  %@ : (none)\n", name]; continue; }
        const char *enc = method_getTypeEncoding(method);
        char ret = enc ? enc[0] : '?';
        if (ret == '@') {
            id value = ((id (*)(id, SEL))objc_msgSend)(object, getter);
            [out appendFormat:@"  %@ (%@) = %@\n", name,
                value ? NSStringFromClass([value class]) : @"nil", value];
        } else if (ret == 'd' || ret == 'f') {
            double value = ((double (*)(id, SEL))objc_msgSend)(object, getter);
            [out appendFormat:@"  %@ = %.2f\n", name, value];
        } else if (ret == 'q' || ret == 'i' || ret == 'l' || ret == 'I' || ret == 'Q' || ret == 'B' || ret == 'c') {
            long long value = ((long long (*)(id, SEL))objc_msgSend)(object, getter);
            [out appendFormat:@"  %@ = %lld\n", name, value];
        } else {
            [out appendFormat:@"  %@ : encoding %s (skipped)\n", name, enc ?: "?"];
        }
    }
    NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:
        @"kagura-coversheet-props.txt"];
    NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
    if (handle) {
        [handle seekToEndOfFile];
        [handle writeData:[out dataUsingEncoding:NSUTF8StringEncoding]];
        [handle closeFile];
    } else {
        [out writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
}

#pragma mark - Full-height layout shim

// CSCoverSheetView's own layout pass pins its wrapper chain to a half-height
// canvas (the mid-presentation geometry). After each pass, re-stretch the
// wrapper, its transformed content, and the full-bleed regions to the real
// display height — the device lock screen is always full height.
static IMP o_sheetViewLayout = NULL;

static void kgcs_stretchChain(UIView *top, CGSize full) {
    NSMutableArray<UIView *> *chain = [NSMutableArray arrayWithObject:top];
    UIView *walker = top;
    while (walker.subviews.count == 1) {
        walker = walker.subviews.firstObject;
        [chain addObject:walker];
    }
    for (UIView *view in chain) {
        if (view.frame.size.height < full.height - 1) {
            view.frame = (CGRect){ view.frame.origin, full };
            [view setNeedsLayout];
        }
    }
}

static void kgcs_stretchBands(UIView *view, CGSize full, NSInteger depth) {
    // Full-width regions that stayed at the mid-presentation height are stretched
    // too; narrower/positioned pieces (glass edges, indicators) are left for their
    // own layout passes to re-derive from the corrected parent.
    if (!view || depth > 4) return;
    for (UIView *child in [view.subviews copy]) {
        if (child.frame.size.width >= full.width - 1 &&
            child.frame.origin.x <= 1 &&
            child.frame.size.height < full.height - 1) {
            child.frame = (CGRect){ CGPointZero, full };
            [child setNeedsLayout];
        }
        kgcs_stretchBands(child, full, depth + 1);
    }
}

static void kgcs_sheetViewLayout(UIView *self, SEL _cmd) {
    if (o_sheetViewLayout) ((void (*)(id, SEL))o_sheetViewLayout)(self, _cmd);
    CGSize full = self.bounds.size;
    if (full.height < 100) return;
    for (UIView *child in [self.subviews copy]) {
        kgcs_stretchChain(child, full);
        kgcs_stretchBands(child, full, 0);
    }
}

static void KGCoverSheetInstallFullHeightLayout(void) {
    static BOOL installed = NO;
    if (installed) return;
    installed = YES;
    Class cls = NSClassFromString(@"CSCoverSheetView");
    if (!cls) return;
    SEL selector = NSSelectorFromString(@"layoutSubviews");
    Method inherited = class_getInstanceMethod(cls, selector);
    if (!inherited) return;
    BOOL declaresOwn = NO;
    unsigned int count = 0;
    Method *own = class_copyMethodList(cls, &count);
    for (unsigned int i = 0; i < count; i++) {
        if (method_getName(own[i]) == selector) { declaresOwn = YES; break; }
    }
    free(own);
    if (!declaresOwn) return;
    o_sheetViewLayout = method_getImplementation(inherited);
    method_setImplementation(inherited, (IMP)kgcs_sheetViewLayout);
}

// Bounce the home icon that sits at `rect` — used when an app closes and the
// window zooms back into its icon.
void KGHomeBounceIconAtRect(CGRect rect) {
    CGPoint target = CGPointMake(CGRectGetMidX(rect), CGRectGetMidY(rect));
    Class iconClass = NSClassFromString(@"SBIconView");
    UIView *best = nil;
    CGFloat bestDistance = CGFLOAT_MAX;
    for (UIWindow *window in UIApplication.sharedApplication.windows) {
        if (window.hidden || !window.rootViewController) continue;
        NSMutableArray<UIView *> *stack = [NSMutableArray arrayWithObject:window.rootViewController.view];
        while (stack.count) {
            UIView *view = stack.lastObject;
            [stack removeLastObject];
            if (iconClass && [view isKindOfClass:iconClass]) {
                CGPoint center = [window convertPoint:CGPointMake(CGRectGetMidX(view.frame), CGRectGetMidY(view.frame))
                                            fromView:view.superview];
                CGFloat distance = hypot(center.x - target.x, center.y - target.y);
                if (distance < bestDistance) { bestDistance = distance; best = view; }
                continue;
            }
            [stack addObjectsFromArray:view.subviews];
        }
    }
    if (!best || bestDistance > 120) return;
    best.transform = CGAffineTransformMakeScale(1.14, 1.14);
    [UIView animateWithDuration:0.34 delay:0 usingSpringWithDamping:0.6 initialSpringVelocity:0.35
                        options:UIViewAnimationOptionCurveEaseOut animations:^{
        best.transform = CGAffineTransformIdentity;
    } completion:nil];
}

#pragma mark - Host

@interface KGCoverSheetHost (LaunchFlyIn)
+ (void)playHomeIconFlyInInView:(UIView *)homeView attempt:(NSInteger)attempt;
@end

@interface KGCoverSheetHost () <UIGestureRecognizerDelegate>
@property (nonatomic, weak) UIView *hostView;@property (nonatomic, weak) UIViewController *hostController;
@property (nonatomic, strong, nullable) UIView *stage;
@property (nonatomic, strong, nullable) UIView *sheetContainer;
@property (nonatomic, strong, nullable) UIViewController *coverSheet;
@property (nonatomic, strong) UIScreenEdgePanGestureRecognizer *openGesture;
@property (nonatomic, strong) UIPanGestureRecognizer *topSwipe;
@property (nonatomic, strong) UITapGestureRecognizer *topTap;
@property (nonatomic, strong) UIPanGestureRecognizer *closeGesture;
@property (nonatomic, assign) BOOL presented;
@property (nonatomic, assign) BOOL built;
@end

@implementation KGCoverSheetHost

+ (BOOL)isInstalled {
    return gCoverSheetInstalled;
}

+ (BOOL)isAvailable {
    Class sheetClass = NSClassFromString(@"CSCoverSheetViewController");
    SEL sheetInit = NSSelectorFromString(@"initWithPageViewControllers:mainPageContentViewController:context:");
    Class pageClass = NSClassFromString(@"CSMainPageContentViewController");
    SEL pageInit = NSSelectorFromString(@"initWithAuthenticationProvider:");
    return sheetClass && pageClass &&
        class_getInstanceMethod(sheetClass, sheetInit) && class_getInstanceMethod(pageClass, pageInit);
}

+ (instancetype)installInView:(UIView *)hostView hostController:(UIViewController *)hostController {
    if (!hostView || !hostController || ![self isAvailable]) return nil;

    KGCoverSheetHost *host = [KGCoverSheetHost new];
    host.hostView = hostView;
    host.hostController = hostController;

    UIScreenEdgePanGestureRecognizer *open =
        [[UIScreenEdgePanGestureRecognizer alloc] initWithTarget:host action:@selector(handleOpenPan:)];
    open.edges = UIRectEdgeTop;
    open.delegate = host;
    open.maximumNumberOfTouches = 1;
    [hostView addGestureRecognizer:open];
    host.openGesture = open;

    // Fallback for the strip iOS physically owns: swipes that start on the home
    // screen's own top area (clock/status region) also open the sheet.
    UIPanGestureRecognizer *topSwipe =
        [[UIPanGestureRecognizer alloc] initWithTarget:host action:@selector(handleTopPan:)];
    topSwipe.delegate = host;
    topSwipe.maximumNumberOfTouches = 1;
    [hostView addGestureRecognizer:topSwipe];
    host.topSwipe = topSwipe;

    // The very top strip belongs to iOS (Notification Center). A tap there is
    // still delivered to the app, so it opens the sheet without a swipe.
    UITapGestureRecognizer *topTap =
        [[UITapGestureRecognizer alloc] initWithTarget:host action:@selector(handleTopTap:)];
    topTap.delegate = host;
    [hostView addGestureRecognizer:topTap];
    host.topTap = topTap;

    [host logGestureEnvironment];

    // Tell UIKit the top-edge preference changed so the system picks it up now
    // rather than on the next appearance transition.
    if ([hostController respondsToSelector:@selector(setNeedsUpdateOfScreenEdgesDeferringSystemGestures)]) {
        [(id)hostController setNeedsUpdateOfScreenEdgesDeferringSystemGestures];
    }
    gCoverSheetInstalled = YES;

    __weak typeof(host) weakHost = host;
    notify_register_dispatch(KGHomeReturnNotificationName.UTF8String, &gHomeReturnToken,
                             dispatch_get_main_queue(), ^(int token) {
        [weakHost dismissAnimated:YES];
    });
    return host;
}

- (BOOL)gestureRecognizer:(UIGestureRecognizer *)gestureRecognizer
        shouldRecognizeSimultaneouslyWithGestureRecognizer:(UIGestureRecognizer *)other {
    // The sheet carries its own scroll/pan recognizers; the dismissal swipe has to
    // see those touches as well, otherwise pulling up over a list does nothing.
    return gestureRecognizer == self.closeGesture || other == self.closeGesture;
}

- (BOOL)gestureRecognizerShouldBegin:(UIGestureRecognizer *)gestureRecognizer {
    UIView *host = [self hostWindowView];
    if (gestureRecognizer == self.topSwipe) {
        if (self.presented) return NO;
        CGPoint location = [self.topSwipe locationInView:host];
        CGPoint velocity = [self.topSwipe velocityInView:host];
        // Generous top band (about a quarter of the screen) and a low speed
        // threshold so a relaxed pull opens it; icons have no downward gesture.
        return location.y <= 200 && velocity.y > 60 && fabs(velocity.y) > fabs(velocity.x);
    }
    if (gestureRecognizer == self.topTap) {
        if (self.presented) return NO;
        return [self.topTap locationInView:host].y <= 60;
    }
    if (gestureRecognizer == self.closeGesture) {
        if (!self.presented) return NO;
        CGPoint velocity = [self.closeGesture velocityInView:host];
        return velocity.y < 0 && fabs(velocity.y) > fabs(velocity.x);
    }
    return YES;
}

- (void)logGestureEnvironment {
    UIWindow *key = UIApplication.sharedApplication.keyWindow;
    UIView *home = self.hostView;
    KGCS_LOG("env key=%@ keyRoot=%@ homeWindow=%@ homeRoot=%@ defer=%lu",
             key, key.rootViewController, home.window,
             home.window.rootViewController,
             (unsigned long)self.hostController.preferredScreenEdgesDeferringSystemGestures);
}

- (UIView *)hostWindowView {
    UIView *view = self.hostView;
    return view.window ?: view;
}

#pragma mark Build

- (BOOL)buildIfNeeded {
    if (self.built) return self.coverSheet != nil;
    self.built = YES;

    UIView *host = [self hostWindowView];
    UIViewController *hostController = self.hostController ?: host.window.rootViewController;
    if (!hostController) {
        KGCS_LOG("build: no host view controller");
        return NO;
    }

    KGCoverSheetInstallStatusBarStubs();
    KGCoverSheetInstallFrameTrace();
    KGCoverSheetInstallFullHeightLayout();
    UIViewController *sheet = KGCoverSheetCreateController(host.window.windowScene);
    if (!sheet) {
        KGCS_LOG("build: controller creation failed");
        return NO;
    }

    // Fresh out of the initializer the sheet lays its content out for a HALF
    // height canvas (422pt on this device): it assumes it is mid-presentation.
    // Tell it the overlay is fully presented before its view loads, so the lock
    // screen layout spans the whole display.
    SEL overlayProgress = NSSelectorFromString(@"initialOverlayPresentationProgress");
    SEL setOverlayProgress = NSSelectorFromString(@"setInitialOverlayPresentationProgress:");
    if ([sheet respondsToSelector:setOverlayProgress]) {
        CGFloat before = ((CGFloat(*)(id, SEL))objc_msgSend)(sheet, overlayProgress);
        ((void(*)(id, SEL, CGFloat))objc_msgSend)(sheet, setOverlayProgress, 1.0);
        KGCS_LOG("initialOverlayPresentationProgress %.2f -> 1.00", (double)before);
    } else {
        KGCS_LOG("initialOverlayPresentationProgress setter unavailable");
    }

    KGCoverSheetProbeProperties(sheet, @"CSCoverSheetViewController");
    if ([sheet respondsToSelector:NSSelectorFromString(@"mainPageContentViewController")]) {
        id mainPage = ((id (*)(id, SEL))objc_msgSend)(sheet, NSSelectorFromString(@"mainPageContentViewController"));
        KGCoverSheetProbeProperties(mainPage, @"CSMainPageContentViewController");
    }

    // The real CoverSheet has no background of its own: on the device it hangs over
    // the wallpaper that the home screen shares (one PosterBoard store), and the
    // home icon layer simply fades away underneath it. KAGURA mirrors that here —
    // the stage stays transparent, and the home screen's subviews fade with the
    // drag while the wallpaper sublayers behind them stay in place.
    UIView *stage = [[UIView alloc] initWithFrame:host.bounds];
    stage.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    stage.backgroundColor = UIColor.clearColor;
    stage.hidden = YES;
    stage.tag = 0x4348;   // 'CH' — marks this host's own layer during home fades

    UIView *container = [[UIView alloc] initWithFrame:stage.bounds];
    container.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    container.backgroundColor = UIColor.clearColor;

    [hostController addChildViewController:sheet];
    sheet.view.frame = container.bounds;
    sheet.view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [container addSubview:sheet.view];
    [sheet didMoveToParentViewController:hostController];
    // Moving a child view into the hierarchy does not fire the appearance
    // callbacks on its own; without them the page never builds its notification
    // list, complications, or wallpaper layers (it stayed "presentingContent: NO").
    [sheet beginAppearanceTransition:YES animated:NO];
    [sheet endAppearanceTransition];
    KGCoverSheetProbeProperties(sheet, @"after appearance");

    // Layout entry points on the sheet base class + whether a context class
    // exists in this process, to drive the full-screen presentation next.
    NSMutableString *api = [NSMutableString string];
    struct { const char *name; } getters[] = {
        { "_updateWithFrameSpecifier:" },
        { "updateForPresentation:" },
        { "effectiveContentSizeForScrollView:" },
        { "setPageViewControllers:" },
        { "updateCoverSheetTransitionProgress:" },
    };
    for (size_t i = 0; i < sizeof(getters) / sizeof(getters[0]); i++) {
        Method method = class_getInstanceMethod(object_getClass(sheet),
            NSSelectorFromString(@(getters[i].name)));
        [api appendFormat:@"%@ : %s\n", @(getters[i].name),
            method ? method_getTypeEncoding(method) : "(none)"];
    }
    for (NSString *candidate in @[@"SBDefaultCoverSheetContext", @"CSCoverSheetContext",
        @"SBCoverSheetContext", @"SBLockScreenCoverSheetContext", @"CSFrameSpecifier",
        @"SBFrameSpecifier", @"CSUIFrameSpecifier", @"CSPresentation",
        @"CSAggregatePresentation", @"CSCoverSheetPresentation"]) {
        Class cls = NSClassFromString(candidate);
        [api appendFormat:@"class %@ = %@\n", candidate, cls ?: @"nil"];
        if (cls) {
            unsigned int initCount = 0;
            Method *inits = class_copyMethodList(cls, &initCount);
            for (unsigned int k = 0; k < initCount && k < 8; k++) {
                NSString *sel = NSStringFromSelector(method_getName(inits[k]));
                if ([sel hasPrefix:@"init"]) [api appendFormat:@"  %@ %s\n", sel,
                    method_getTypeEncoding(inits[k])];
            }
            free(inits);
        }
    }
    {
        NSString *path = [NSTemporaryDirectory() stringByAppendingPathComponent:
            @"kagura-coversheet-props.txt"];
        NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
        NSData *data = [api dataUsingEncoding:NSUTF8StringEncoding];
        if (handle) { [handle seekToEndOfFile]; [handle writeData:data]; [handle closeFile]; }
        else { [api writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil]; }
    }

    [stage addSubview:container];
    [hostController.view addSubview:stage];

    // The sheet sizes its content wrapper for a half-height canvas (it assumes it
    // is mid-presentation). Stretch the wrapper chain to the real display and let
    // SpringBoard's frame-based layout re-derive everything from those bounds.
    UIView *contentRoot = sheet.view.subviews.firstObject;
    NSMutableArray<UIView *> *stretch = [NSMutableArray array];
    UIView *walker = contentRoot;
    while (walker.subviews.count == 1) { [stretch addObject:walker]; walker = walker.subviews.firstObject; }
    [stretch addObject:walker];
    for (UIView *view in stretch) {
        view.frame = CGRectMake(0, 0, host.bounds.size.width, host.bounds.size.height);
    }
    [self setNeedsLayoutRecursively:sheet.view];
    [sheet.view layoutIfNeeded];
    KGCS_LOG("stretched %@ (+%lu ancestors) to %@",
             NSStringFromClass(contentRoot.class), (unsigned long)stretch.count - 1,
             NSStringFromCGRect(contentRoot.frame));

    // Drive the sheet's own pull-down machinery to "fully presented". SpringBoard
    // feeds these while the finger drags; a plain view add leaves the sheet in its
    // mid-presentation geometry (half-height glass panel).
    Class sheetClass = object_getClass(sheet);
    SEL transSel = NSSelectorFromString(@"updateCoverSheetTransitionProgress:");
    Method transMethod = class_getInstanceMethod(sheetClass, transSel);
    const char *transEnc = transMethod ? method_getTypeEncoding(transMethod) : "";
    KGCS_LOG("updateCoverSheetTransitionProgress encoding=%s", transEnc);
    if (transEnc[0] == 'v' && strchr(transEnc, 'd')) {
        ((void (*)(id, SEL, double))objc_msgSend)(sheet, transSel, 1.0);
        [self setNeedsLayoutRecursively:sheet.view];
        [sheet.view layoutIfNeeded];
        KGCS_LOG("after progress: wrapper=%@", NSStringFromCGRect(contentRoot.frame));
    }

    UIPanGestureRecognizer *close = [[UIPanGestureRecognizer alloc] initWithTarget:self
                                                                          action:@selector(handleClosePan:)];
    close.delegate = self;
    close.maximumNumberOfTouches = 1;
    [stage addGestureRecognizer:close];

    self.stage = stage;
    self.sheetContainer = container;
    self.coverSheet = sheet;
    self.closeGesture = close;

    stage.transform = CGAffineTransformMakeTranslation(0, -host.bounds.size.height);
    KGCS_LOG("build: ok frame=%@ page=%@", NSStringFromCGRect(stage.frame),
             NSStringFromClass([sheet class]));
    return YES;
}

#pragma mark Presentation

- (void)setNeedsLayoutRecursively:(UIView *)view {
    if (!view) return;
    [view setNeedsLayout];
    for (UIView *child in view.subviews) [self setNeedsLayoutRecursively:child];
}

- (void)setHomeContentFade:(CGFloat)fade {    // Mirror the device behavior: the home screen's layers fade away while the
    // shared wallpaper behind them stays. The wallpaper lives in sublayers of the
    // home view, so fading subviews only touches icons, labels, and bars.
    UIView *home = self.hostController.view;
    if (!home) return;
    CGFloat alpha = MIN(1, MAX(0, fade));
    for (UIView *view in home.subviews) {
        if (view.tag == 0x4348) continue;   // this host's stage
        view.alpha = alpha;
        view.userInteractionEnabled = (alpha > 0.01);
    }
}

// The home returns like it does after a real unlock: the icon grid pops back
// with a small spring scale instead of a plain crossfade.
- (void)popHomeContent {
    NSMutableArray<UIView *> *content = [NSMutableArray array];
    for (UIView *view in self.hostController.view.subviews) {
        if (view.tag == 0x4348) continue;   // this host's stage
        [content addObject:view];
    }
    for (UIView *view in content) {
        view.transform = CGAffineTransformMakeScale(1.08, 1.08);
    }
    [UIView animateWithDuration:0.38 delay:0 usingSpringWithDamping:0.62 initialSpringVelocity:0.4
                        options:UIViewAnimationOptionCurveEaseOut animations:^{
        for (UIView *view in content) view.transform = CGAffineTransformIdentity;
    } completion:nil];
}

// The unlock motion: every icon flies in from outside the screen along the line
// from the display center through its slot, overshoots, and springs into place.
// SpringBoard's own icon views (SBIconView) are animated directly; the outermost
// one wins so folder contents do not double-animate.
// Core fly-in, shared by the CoverSheet dismissal and the app launch. Returns
// the number of views animated so callers can retry while the grid is still
// being built.
static NSUInteger KGCSAnimateIconsIn(UIView *home) {
    if (!home) return 0;
    CGSize size = home.bounds.size;
    if (size.width < 2 || size.height < 2) return 0;
    CGPoint center = CGPointMake(size.width / 2.0, size.height / 2.0);
    CGFloat diagonal = hypot(size.width, size.height);

    Class iconClass = NSClassFromString(@"SBIconView");
    NSMutableArray<UIView *> *icons = [NSMutableArray array];
    UIView *dock = nil;
    if (iconClass) {
        NSMutableArray<UIView *> *stack = [NSMutableArray arrayWithObject:home];
        while (stack.count && icons.count < 80) {
            UIView *view = stack.lastObject;
            [stack removeLastObject];
            NSString *name = NSStringFromClass(view.class);
            // The Dock travels as one unit; its icons never animate on their own.
            if (view != home && [name containsString:@"Dock"]) {
                if (!dock) dock = view;
                continue;
            }
            if ([view isKindOfClass:iconClass]) {
                if (view.window == home.window) [icons addObject:view];
                continue;   // do not descend: fly each visible icon once
            }
            [stack addObjectsFromArray:view.subviews];
        }
    }
    if (icons.count == 0 && !dock) return 0;

    // Distance from the display center decides both travel and bounce strength.
    NSMutableArray<UIView *> *movers = [icons mutableCopy];
    if (dock) [movers addObject:dock];
    NSUInteger count = movers.count;
    CGPoint *slot = calloc(count, sizeof(CGPoint));
    CGFloat *reach = calloc(count, sizeof(CGFloat));
    if (!slot || !reach) { free(slot); free(reach); return 0; }
    CGFloat maxReach = 1;
    for (NSUInteger i = 0; i < count; i++) {
        UIView *view = movers[i];
        CGPoint local = [home convertPoint:CGPointMake(CGRectGetMidX(view.frame), CGRectGetMidY(view.frame))
                                  fromView:view.superview];
        slot[i] = local;
        CGFloat dx = local.x - center.x, dy = local.y - center.y;
        reach[i] = sqrt(dx * dx + dy * dy);
        if (reach[i] > maxReach) maxReach = reach[i];
    }

    for (NSUInteger i = 0; i < count; i++) {
        UIView *view = movers[i];
        CGFloat len = reach[i] < 1 ? 1 : reach[i];
        CGFloat dx = slot[i].x - center.x, dy = slot[i].y - center.y;
        if (reach[i] < 1) { dx = 0; dy = -1; }
        CGFloat outward = MIN(1, reach[i] / maxReach);   // 0 = center, 1 = outermost
        CGFloat travel = len + diagonal * 0.55;
        CGFloat delay = MIN(0.08, len / MAX(1, diagonal) * 0.16);
        // Fast launch out of the edge, short settle, a little more overshoot.
        // High initial velocity + near-critical damping = quick start, soft tail.
        CGFloat damping = 0.94 - 0.10 * outward;
        CGFloat velocity = 1.20 + 0.60 * outward;
        view.transform = CGAffineTransformMakeTranslation(dx / len * travel, dy / len * travel);
        [UIView animateWithDuration:0.50 delay:delay usingSpringWithDamping:damping
              initialSpringVelocity:velocity options:UIViewAnimationOptionCurveEaseOut animations:^{
            view.transform = CGAffineTransformIdentity;
        } completion:nil];
    }
    free(slot);
    free(reach);
    return count;
}

- (void)flyInHomeIcons {
    if (KGCSAnimateIconsIn(self.hostController.view) == 0) [self popHomeContent];
}

+ (void)playHomeIconFlyInInView:(UIView *)homeView {
    [self playHomeIconFlyInInView:homeView attempt:0];
}

+ (void)playHomeIconFlyInInView:(UIView *)homeView attempt:(NSInteger)attempt {
    if (!homeView) return;
    NSUInteger moved = KGCSAnimateIconsIn(homeView);
    if (moved > 0) {
        KGCS_LOG("home fly-in played on launch (attempt %ld, %lu views)", (long)attempt, (unsigned long)moved);
        NSString *report = [NSString stringWithFormat:@"played attempt=%ld views=%lu\n",
                            (long)attempt, (unsigned long)moved];
        [report writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-launch-flyin.txt"]
                 atomically:YES encoding:NSUTF8StringEncoding error:nil];
        return;
    }
    if (attempt >= 12) return;   // give up after ~3.6s
    __weak UIView *weakView = homeView;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [self playHomeIconFlyInInView:weakView attempt:attempt + 1];
    });
}

- (void)presentAnimated:(BOOL)animated {
    UIView *host = [self hostWindowView];
    if (!host || self.presented || ![self buildIfNeeded]) return;

    self.presented = YES;
    self.stage.hidden = NO;
    [self.stage.superview bringSubviewToFront:self.stage];
    extern void KGPosterApplyState(NSString *stateName);
    KGPosterApplyState(@"Locked");

    void (^changes)(void) = ^{
        self.stage.transform = CGAffineTransformIdentity;
        [self setHomeContentFade:0];
    };
    if (!animated) {
        changes();
        return;
    }
    [UIView animateWithDuration:0.42 delay:0 usingSpringWithDamping:0.88 initialSpringVelocity:0.2
                        options:UIViewAnimationOptionBeginFromCurrentState | UIViewAnimationOptionAllowUserInteraction
                     animations:changes completion:nil];
}

- (void)dismissAnimated:(BOOL)animated {
    if (!self.presented) return;
    self.presented = NO;
    // Icons launch their fly-in immediately so the motion overlaps the sheet
    // sliding away, like the real unlock; the fade below just brings them back
    // into full opacity.
    [self setHomeContentFade:1];
    [self flyInHomeIcons];
    extern void KGPosterApplyState(NSString *stateName);
    KGPosterApplyState(@"Unlock");

    CGFloat height = self.stage.bounds.size.height;
    void (^changes)(void) = ^{
        self.stage.transform = CGAffineTransformMakeTranslation(0, -height);
    };
    void (^finished)(BOOL) = ^(BOOL done) {
        if (!self.presented) {
            self.stage.hidden = YES;
            [self setHomeContentFade:1];
        }
    };
    if (!animated) {
        changes();
        finished(YES);
        return;
    }
    [UIView animateWithDuration:0.32 delay:0
                        options:UIViewAnimationOptionBeginFromCurrentState | UIViewAnimationOptionAllowUserInteraction
                     animations:changes completion:finished];
}

- (NSString *)debugSummary {
    if (!self.coverSheet) return @"coversheet=not-built";
    UIView *view = self.coverSheet.view;
    return [NSString stringWithFormat:
            @"coversheet presented=%d stageHidden=%d stageAlpha=%.2f stageFrame=%@ inWindow=%d viewFrame=%@ subviews=%lu",
            self.presented, self.stage.isHidden, self.stage.alpha,
            NSStringFromCGRect(self.stage.frame), view.window != nil,
            NSStringFromCGRect(view.frame), (unsigned long)view.subviews.count];
}

- (void)dumpViewTree {
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"keyWindow=%@ presented=%d\n",
        UIApplication.sharedApplication.keyWindow, self.presented];
    for (UIWindow *window in UIApplication.sharedApplication.windows) {
        [out appendFormat:@"window %p %@ level=%.0f frame=%@ hidden=%@ alpha=%.2f\n",
            window, NSStringFromClass(window.class), (double)window.windowLevel,
            NSStringFromCGRect(window.frame), window.isHidden ? @"YES" : @"NO", window.alpha];
    }
    if (self.coverSheet) {
        [out appendString:@"--- sheet tree ---\n"];
        [self dumpViewRecursion:self.coverSheet.view depth:0 into:out];
    }
    [out writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kagura-coversheet-tree.txt"]
          atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

- (void)dumpViewRecursion:(UIView *)view depth:(NSInteger)depth into:(NSMutableString *)out {
    if (!view || depth > 5) return;
    for (NSInteger i = 0; i < depth; i++) [out appendString:@"  "];
    [out appendFormat:@"%@ %p frame=%@ alpha=%.2f hidden=%@ tag=%lu\n",
        NSStringFromClass(view.class), view, NSStringFromCGRect(view.frame),
        view.alpha, view.isHidden ? @"YES" : @"NO", (unsigned long)view.tag];
    for (UIView *child in view.subviews) [self dumpViewRecursion:child depth:depth + 1 into:out];
}

#pragma mark Gestures
- (void)handleOpenPan:(UIScreenEdgePanGestureRecognizer *)gesture {
    UIView *host = [self hostWindowView];
    if (!host) return;

    if (gesture.state == UIGestureRecognizerStateBegan) {
        KGCS_LOG("edge pan began at %.0f", [gesture locationInView:host].y);
        if (self.presented) return;
        // Drive the poster transition with the sheet's motion, not only at the end.
        extern void KGPosterApplyState(NSString *stateName);
        KGPosterApplyState(@"Locked");
        if (![self buildIfNeeded]) return;
        self.stage.hidden = NO;
        [self.stage.superview bringSubviewToFront:self.stage];
    }
    if (self.presented || self.stage.hidden) return;

    CGFloat height = MAX(1, host.bounds.size.height);
    CGFloat translation = MAX(0, [gesture translationInView:host].y);
    CGFloat progress = MIN(1, translation / height);

    self.stage.transform = CGAffineTransformMakeTranslation(0, -height + translation);
    [self setHomeContentFade:1 - progress];

    if (gesture.state == UIGestureRecognizerStateEnded ||
        gesture.state == UIGestureRecognizerStateCancelled) {
        CGFloat velocity = [gesture velocityInView:host].y;
        if (progress > 0.22 || velocity > 650) {
            // presentAnimated: expects to start from the current drag position.
            self.presented = NO;
            self.stage.transform = CGAffineTransformMakeTranslation(0, -height + translation);
            [self presentAnimated:YES];
        } else {
            [UIView animateWithDuration:0.25 animations:^{
                self.stage.transform = CGAffineTransformMakeTranslation(0, -height);
                [self setHomeContentFade:1];
            } completion:^(BOOL done) {
                if (!self.presented) self.stage.hidden = YES;
            }];
        }
    }
}

- (void)handleTopPan:(UIPanGestureRecognizer *)gesture {
    UIView *host = [self hostWindowView];
    if (!host || self.presented) return;

    if (gesture.state == UIGestureRecognizerStateBegan) {
        CGFloat startY = [gesture locationInView:host].y;
        KGCS_LOG("top pan began at %.0f", startY);
        extern void KGPosterApplyState(NSString *stateName);
        KGPosterApplyState(@"Locked");
        // Snap the gesture to the top of the drag zone: the sheet then follows the
        // finger 1:1 from wherever in the top area the swipe actually started.
        [gesture setTranslation:CGPointMake(0, MAX(24, startY)) inView:host];
        if (![self buildIfNeeded]) return;
        self.stage.hidden = NO;
        [self.stage.superview bringSubviewToFront:self.stage];
    }
    if (self.presented || self.stage.hidden) return;

    CGFloat height = MAX(1, host.bounds.size.height);
    CGFloat translation = MAX(0, [gesture translationInView:host].y);
    CGFloat progress = MIN(1, translation / height);

    self.stage.transform = CGAffineTransformMakeTranslation(0, -height + translation);
    [self setHomeContentFade:1 - progress];

    if (gesture.state == UIGestureRecognizerStateEnded ||
        gesture.state == UIGestureRecognizerStateCancelled) {
        CGFloat velocity = [gesture velocityInView:host].y;
        if (progress > 0.22 || velocity > 650) {
            self.presented = NO;
            self.stage.transform = CGAffineTransformMakeTranslation(0, -height + translation);
            [self presentAnimated:YES];
        } else {
            [UIView animateWithDuration:0.25 animations:^{
                self.stage.transform = CGAffineTransformMakeTranslation(0, -height);
                [self setHomeContentFade:1];
            } completion:^(BOOL done) {
                if (!self.presented) self.stage.hidden = YES;
            }];
        }
    }
}

- (void)handleTopTap:(UITapGestureRecognizer *)gesture {
    if (gesture.state != UIGestureRecognizerStateRecognized || self.presented) return;
    UIView *host = [self hostWindowView];
    KGCS_LOG("top tap open at %.0f", [gesture locationInView:host].y);
    [self presentAnimated:YES];
}

- (void)handleClosePan:(UIPanGestureRecognizer *)gesture {
    if (!self.presented) return;
    if (gesture.state == UIGestureRecognizerStateBegan) {
        extern void KGPosterApplyState(NSString *stateName);
        KGPosterApplyState(@"Unlock");
    }
    UIView *host = [self hostWindowView];
    CGFloat height = MAX(1, host.bounds.size.height);
    // Dismissal travels upward from the fully presented position.
    CGFloat translation = MIN(0, [gesture translationInView:host].y);

    switch (gesture.state) {
        case UIGestureRecognizerStateChanged:
            self.stage.transform = CGAffineTransformMakeTranslation(0, translation);
            // Keep the grid hidden during the drag; dismissing launches the
            // fly-in, snapping back leaves the home as it was.
            [self setHomeContentFade:0];
            break;
        case UIGestureRecognizerStateEnded:
        case UIGestureRecognizerStateCancelled: {
            CGFloat velocity = [gesture velocityInView:host].y;
            if (-translation > height * 0.18 || velocity < -600) {
                [self dismissAnimated:YES];
            } else {
                self.presented = YES;
                [UIView animateWithDuration:0.3 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:0
                                    options:UIViewAnimationOptionBeginFromCurrentState | UIViewAnimationOptionAllowUserInteraction
                                 animations:^{
                    self.stage.transform = CGAffineTransformIdentity;
                    [self setHomeContentFade:0];
                } completion:nil];
            }
            break;
        }
        default:
            break;
    }
}

@end
